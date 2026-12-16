// SPDX-License-Identifier: MIT

package dpt

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// The services features looks at closely: what they speak, and how old
// it is.  Nothing logs in, and each is asked with as few connections as
// will do.

// HTTPInfo is HTTP on TCP 80.
type HTTPInfo struct {
	Code     int    `json:"code"`
	Redirect string `json:"redirect,omitempty"`
	Server   string `json:"server,omitempty"`
}

// HTTPSInfo is TLS and its certificate on TCP 443.
type HTTPSInfo struct {
	Version  string        `json:"version"` // the best it offers
	Cipher   string        `json:"cipher"`
	Cert     *CertInfo     `json:"certificate,omitempty"`
	Problems []CertProblem `json:"problems,omitempty"`
}

// SSHInfo is what an SSH server offers.
type SSHInfo struct {
	Banner   string        `json:"banner"`
	Kex      []string      `json:"kex,omitempty"`
	HostKeys []string      `json:"host_keys,omitempty"`
	Ciphers  []string      `json:"ciphers,omitempty"`
	MACs     []string      `json:"macs,omitempty"`
	Problems []CertProblem `json:"problems,omitempty"`
	Client   string        `json:"client,omitempty"` // how a current ssh gets in
}

// RDPInfo is Remote Desktop's security.
type RDPInfo struct {
	TLS      bool          `json:"tls"`
	NLA      bool          `json:"nla"`          // offered
	NLAOnly  bool          `json:"nla_required"` // nothing less is taken
	Old      bool          `json:"rdp_security"` // the old RDP encryption is taken
	HTTPS    *HTTPSInfo    `json:"certificate,omitempty"`
	Problems []CertProblem `json:"problems,omitempty"`
}

// VNCInfo is a VNC server's version and security types.
type VNCInfo struct {
	Version  string        `json:"version"`
	Types    []string      `json:"security_types,omitempty"`
	Refused  string        `json:"refused,omitempty"`
	Problems []CertProblem `json:"problems,omitempty"`
}

// oldTLS is crypto/tls at its most willing, for old servers.
func oldTLS(name string) *tls.Config {
	c := &tls.Config{InsecureSkipVerify: true, ServerName: name, MinVersion: tls.VersionTLS10}
	for _, l := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range l {
			c.CipherSuites = append(c.CipherSuites, s.ID)
		}
	}
	return c
}

// dptServices asks HTTP, HTTPS, SSH, telnet, RDP and VNC, all at once.
func dptServices(ctx context.Context, ip net.IP, name string, o DPTOptions, f *DPTFeatures) {
	to, a := o.Timeout, ip.String()
	var wg sync.WaitGroup
	run := func(fn func()) { wg.Add(1); go func() { defer wg.Done(); fn() }() }
	run(func() { f.HTTP = httpProbe(ctx, tcpDial(a, 80, to), name, a, to) })
	run(func() { f.HTTPS = httpsProbe(ctx, tcpDial(a, 443, to), name, a, to) })
	run(func() { f.SSH = sshProbe(ctx, tcpDial(a, 22, to), to) })
	run(func() { f.Telnet = telnetProbe(ctx, tcpDial(a, 23, to), to) })
	run(func() { f.RDP = rdpProbe(ctx, tcpDial(a, 3389, to), name, a, to) })
	run(func() { f.VNC = vncProbe(ctx, tcpDial(a, 5900, to), to) })
	wg.Wait()
}

func httpProbe(ctx context.Context, dial dialFunc, name, ip string, timeout time.Duration) *HTTPInfo {
	host := name
	if host == "" {
		host = ip
		if strings.Contains(ip, ":") {
			host = "[" + ip + "]"
		}
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10}
	cl := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+host+"/", nil)
	if err != nil {
		return nil
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil
	}
	resp.Body.Close()
	return &HTTPInfo{Code: resp.StatusCode, Redirect: Safe(resp.Header.Get("Location")), Server: Safe(resp.Header.Get("Server"))}
}

func httpsProbe(ctx context.Context, dial dialFunc, name, ip string, timeout time.Duration) *HTTPSInfo {
	a, chain, err := tlsCerts(ctx, dial, name, timeout)
	if a == nil {
		return nil
	}
	h := &HTTPSInfo{Version: TLSVersionWord(a.Version), Cipher: tlsCipherName(a.Cipher)}
	if a.Version < verTLS12 {
		h.Problems = append(h.Problems, CertProblem{Status: DPTFail, What: "nothing newer than " + h.Version + ": current browsers refuse it"})
	}
	if st, why := tlsCipherGrade(h.Cipher); st == DPTFail {
		h.Problems = append(h.Problems, CertProblem{Status: st, What: why})
	}
	if err != nil {
		h.Problems = append(h.Problems, CertProblem{Status: DPTFail, What: err.Error()})
		return h
	}
	host := name
	if host == "" {
		host = ip
	}
	if len(chain) > 0 {
		h.Cert = chain[0]
	}
	h.Problems = append(h.Problems, certProblems(chain, host, nil)...)
	return h
}

func telnetProbe(ctx context.Context, dial dialFunc, timeout time.Duration) bool {
	c, err := dial(ctx)
	if err != nil {
		return false
	}
	defer c.Close()
	t := newConnectConn(c)
	return len(t.first(timeout)) > 0 || t.telnet
}

// ------------------------------------------------------------------ SSH

// what a current OpenSSH client (10.x) offers by default
var (
	sshKexNow = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}
	sshKeysNow = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256"}
	sshEncNow  = []string{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"}
	sshMACNow  = []string{"umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
		"hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com", "hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"}
	// what it still has, when asked for by name, best first
	sshKexOld = []string{"diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1"}
	sshKeyOld = []string{"ssh-rsa"}
	sshEncOld = []string{"aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"}
	sshMACOld = []string{"hmac-sha1-96", "hmac-md5", "hmac-md5-96"}
)

func sshShared(a, b []string) bool {
	return slices.ContainsFunc(a, func(s string) bool { return slices.Contains(b, s) })
}

// sshProbe reads the server's version and the algorithms it offers,
// which it sends in the clear before anyone logs in.
func sshProbe(ctx context.Context, dial dialFunc, timeout time.Duration) *SSHInfo {
	c, err := dial(ctx)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	r := bufio.NewReaderSize(c, 4096)
	s := &SSHInfo{}
	for i := 0; i < 20; i++ { // lines may come before the version
		l, err := r.ReadSlice('\n')
		if err != nil {
			return nil
		}
		if strings.HasPrefix(string(l), "SSH-") {
			s.Banner = Safe(strings.TrimSpace(string(l)))
			break
		}
	}
	if s.Banner == "" {
		return nil
	}
	if !strings.HasPrefix(s.Banner, "SSH-2.") && !strings.HasPrefix(s.Banner, "SSH-1.99") {
		s.Problems = []CertProblem{{Status: DPTFail, What: "SSH protocol 1 only: broken, and no current client speaks it"}}
		return s
	}
	if strings.HasPrefix(s.Banner, "SSH-1.99") {
		s.Problems = append(s.Problems, CertProblem{Status: DPTFail, What: "still takes SSH protocol 1 (1.99)"})
	}
	io.WriteString(c, "SSH-2.0-dpt\r\n")
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return s
	}
	n := int(binary.BigEndian.Uint32(h[:]))
	if n < 20 || n > 35000 {
		return s
	}
	b := make([]byte, n-1)
	if _, err := io.ReadFull(r, b); err != nil || int(h[4]) >= len(b) {
		return s
	}
	s.parseKexInit(b[:len(b)-int(h[4])])
	return s
}

// parseKexInit reads SSH_MSG_KEXINIT: its type, a cookie, ten lists.
func (s *SSHInfo) parseKexInit(b []byte) {
	if len(b) < 17 || b[0] != 20 {
		return
	}
	b = b[17:]
	var lists [][]string
	for len(lists) < 10 && len(b) >= 4 {
		n := int(binary.BigEndian.Uint32(b))
		if n < 0 || n > len(b)-4 {
			return
		}
		var l []string
		for _, w := range strings.Split(string(b[4:4+n]), ",") {
			if w != "" {
				l = append(l, Safe(w))
			}
		}
		lists = append(lists, l)
		b = b[4+n:]
	}
	if len(lists) < 6 {
		return
	}
	s.Kex, s.HostKeys, s.Ciphers, s.MACs = lists[0], lists[1], lists[3], lists[5]
	s.judge()
}

func (s *SSHInfo) judge() {
	old := func(l []string, bad func(string) bool) string {
		var w []string
		for _, a := range l {
			if bad(a) {
				w = append(w, a)
			}
		}
		return strings.Join(w, ", ")
	}
	add := func(st, what, list string) {
		if list != "" {
			s.Problems = append(s.Problems, CertProblem{Status: st, What: what + ": " + list})
		}
	}
	add(DPTFail, "weak key exchange", old(s.Kex, func(a string) bool { return slices.Contains(sshKexOld, a) }))
	if slices.Contains(s.HostKeys, "ssh-dss") {
		add(DPTFail, "weak host key", "ssh-dss (DSA)")
	}
	if slices.Contains(s.HostKeys, "ssh-rsa") && !sshShared(s.HostKeys, sshKeysNow) {
		add(DPTFail, "host key signed only with SHA-1", "ssh-rsa")
	}
	add(DPTFail, "weak ciphers", old(s.Ciphers, func(a string) bool {
		return strings.HasSuffix(a, "-cbc") || strings.HasPrefix(a, "arcfour") || strings.HasSuffix(a, "-cbc@lysator.liu.se") || a == "none"
	}))
	add(DPTWarn, "weak MACs", old(s.MACs, func(a string) bool { return strings.Contains(a, "md5") || strings.HasSuffix(a, "-96") || a == "none" }))
	// how a current ssh gets in: the options for what it no longer offers itself
	var opts []string
	for _, x := range []struct {
		opt            string
		have, now, old []string
	}{{"KexAlgorithms", s.Kex, sshKexNow, sshKexOld}, {"HostKeyAlgorithms", s.HostKeys, sshKeysNow, sshKeyOld},
		{"Ciphers", s.Ciphers, sshEncNow, sshEncOld}, {"MACs", s.MACs, sshMACNow, sshMACOld}} {
		if sshShared(x.have, x.now) || x.opt == "MACs" && slices.ContainsFunc(s.Ciphers, func(c string) bool {
			return slices.Contains(sshEncNow[:3], c) // these carry their own MAC
		}) {
			continue
		}
		i := slices.IndexFunc(x.old, func(a string) bool { return slices.Contains(x.have, a) })
		if i < 0 {
			s.Client = "a current ssh cannot get in (no " + x.opt + " in common): an older ssh client, kept for this, or the console"
			return
		}
		opts = append(opts, "-o "+x.opt+"=+"+x.old[i])
	}
	if len(opts) > 0 {
		s.Client = "ssh " + strings.Join(opts, " ")
	}
}

// ------------------------------------------------------------------ RDP

// RDP's first exchange (MS-RDPBCGR 2.2.1.1): the client says which
// security it can do, the server picks.
const (
	rdpOld    = 0
	rdpTLS    = 1
	rdpNLA    = 2
	rdpNLAExt = 8
)

// rdpAsk sends the request for protocols on c.  picked is the server's
// choice, or failed its refusal code; a server from before all this
// answers with neither, and means the old security.
func rdpAsk(c net.Conn, protocols uint32, timeout time.Duration) (picked, failed uint32, err error) {
	c.SetDeadline(time.Now().Add(timeout))
	b := []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[15:], protocols)
	if _, err := c.Write(b); err != nil {
		return 0, 0, err
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return 0, 0, err
	}
	n := int(binary.BigEndian.Uint16(h[2:]))
	if h[0] != 3 || n < 11 || n > 512 {
		return 0, 0, errors.New("not RDP")
	}
	a := make([]byte, n-4)
	if _, err := io.ReadFull(c, a); err != nil {
		return 0, 0, err
	}
	if a[1]&0xf0 != 0xd0 {
		return 0, 0, errors.New("not RDP")
	}
	if len(a) >= 15 {
		v := binary.LittleEndian.Uint32(a[11:])
		switch a[7] {
		case 2:
			return v, 0, nil
		case 3:
			return 0, v, nil
		}
	}
	return rdpOld, 0, nil
}

// rdpTLSDial gives connections on which RDP has just agreed to start TLS.
func rdpTLSDial(dial dialFunc, timeout time.Duration) dialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		c, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		p, f, err := rdpAsk(c, rdpTLS|rdpNLA, timeout)
		if err == nil && (f != 0 || p == rdpOld) {
			err = errTLSRefused{"this RDP server has only the old RDP encryption"}
		}
		if err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
}

func rdpProbe(ctx context.Context, dial dialFunc, name, ip string, timeout time.Duration) *RDPInfo {
	ask := func(p uint32) (uint32, uint32, error) {
		c, err := dial(ctx)
		if err != nil {
			return 0, 0, err
		}
		defer c.Close()
		return rdpAsk(c, p, timeout)
	}
	p, failed, err := ask(rdpTLS | rdpNLA | rdpNLAExt)
	if err != nil {
		return nil
	}
	r := &RDPInfo{NLA: failed == 0 && p&(rdpNLA|rdpNLAExt) != 0, TLS: failed == 0 && p != rdpOld}
	if failed == 0 && p == rdpOld {
		r.Old = true
	} else if _, f, err := ask(rdpOld); err == nil && f == 0 {
		r.Old = true
	}
	if r.NLA && !r.Old {
		_, f, err := ask(rdpTLS)
		r.NLAOnly = err == nil && f != 0
	}
	if r.Old {
		r.Problems = append(r.Problems, CertProblem{Status: DPTFail, What: "takes the old RDP encryption: it can be listened in on"})
	}
	if !r.NLAOnly {
		r.Problems = append(r.Problems, CertProblem{Status: DPTWarn, What: "does not require NLA: anyone reaches the login screen"})
	}
	if r.TLS {
		if r.HTTPS = httpsProbe(ctx, rdpTLSDial(dial, timeout), name, ip, timeout); r.HTTPS != nil {
			r.Problems = append(r.Problems, r.HTTPS.Problems...)
			r.HTTPS.Problems = nil
		}
	}
	return r
}

// ------------------------------------------------------------------ VNC

var vncTypes = map[byte]string{1: "none", 2: "VNC password", 5: "RA2", 6: "RA2ne", 16: "Tight", 17: "Ultra", 18: "TLS", 19: "VeNCrypt (TLS)",
	20: "SASL", 30: "Apple Remote Desktop", 33: "Apple", 35: "Apple", 36: "Apple", 129: "RA2-256", 130: "RA2ne-256"}

func vncProbe(ctx context.Context, dial dialFunc, timeout time.Duration) *VNCInfo {
	c, err := dial(ctx)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	var v [12]byte
	if _, err := io.ReadFull(c, v[:]); err != nil || string(v[:4]) != "RFB " {
		return nil
	}
	r := &VNCInfo{Version: Safe(strings.TrimSpace(string(v[4:])))}
	say, list := "RFB 003.008\n", true
	if s := string(v[4:11]); s < "003.007" {
		say, list = "RFB 003.003\n", false
	} else if s < "003.008" {
		say = "RFB 003.007\n"
	}
	io.WriteString(c, say)
	var types []byte
	if list {
		var n [1]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return r
		}
		types = make([]byte, n[0])
		if _, err := io.ReadFull(c, types); err != nil {
			return r
		}
	} else {
		var t [4]byte
		if _, err := io.ReadFull(c, t[:]); err != nil {
			return r
		}
		if t[3] != 0 {
			types = []byte{t[3]}
		}
	}
	if len(types) == 0 { // refused: the reason follows
		var n [4]byte
		if _, err := io.ReadFull(c, n[:]); err == nil {
			b := make([]byte, min(binary.BigEndian.Uint32(n[:]), 200))
			m, _ := io.ReadFull(c, b)
			r.Refused = Safe(string(b[:m]))
		}
		return r
	}
	encrypted := false
	for _, t := range types {
		w, ok := vncTypes[t]
		if !ok {
			w = fmt.Sprintf("type %d", t)
		}
		if !slices.Contains(r.Types, w) {
			r.Types = append(r.Types, w)
		}
		encrypted = encrypted || t == 5 || t == 18 || t == 19 || t == 129
	}
	if slices.Contains(types, 1) {
		r.Problems = append(r.Problems, CertProblem{Status: DPTFail, What: "no password: anyone who reaches it has the screen"})
	}
	if !encrypted {
		r.Problems = append(r.Problems, CertProblem{Status: DPTWarn, What: "no encryption that dpt knows: the screen and keys may go in the clear; use it through an SSH tunnel or VPN"})
	}
	return r
}

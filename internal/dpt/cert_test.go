// SPDX-License-Identifier: MIT

package dpt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTCP serves each connection with serve, and gives a dialer to it.
func fakeTCP(t *testing.T, serve func(net.Conn)) (dialFunc, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				serve(c)
			}()
		}
	}()
	p := l.Addr().(*net.TCPAddr).Port
	return tcpDial("127.0.0.1", p, time.Second), p
}

func makeCert(t *testing.T, key any, pub any, mod func(*x509.Certificate)) []byte {
	t.Helper()
	tp := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "switch"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour), DNSNames: []string{"switch.test"}}
	mod(tp)
	der, err := x509.CreateCertificate(rand.Reader, tp, tp, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func hasProblem(ps []CertProblem, status, what string) bool {
	for _, p := range ps {
		if p.Status == status && strings.Contains(p.What, what) {
			return true
		}
	}
	return false
}

func TestCertProblems(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, host, status, what string
		der                      []byte
	}{
		{"expired", "switch.test", DPTFail, "expired", makeCert(t, ec, &ec.PublicKey, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-24 * time.Hour) })},
		{"not yet", "switch.test", DPTFail, "not valid until", makeCert(t, ec, &ec.PublicKey, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(24 * time.Hour) })},
		{"another name", "10.0.0.1", DPTWarn, "not for 10.0.0.1", makeCert(t, ec, &ec.PublicKey, func(*x509.Certificate) {})},
		{"self-signed", "switch.test", DPTWarn, "self-signed", makeCert(t, ec, &ec.PublicKey, func(*x509.Certificate) {})},
		{"short key", "switch.test", DPTWarn, "RSA key of 1024 bits", makeCert(t, weak, &weak.PublicKey, func(*x509.Certificate) {})},
		{"SHA-1", "switch.test", DPTWarn, "SHA-1", makeCert(t, weak, &weak.PublicKey, func(c *x509.Certificate) { c.SignatureAlgorithm = x509.SHA1WithRSA })},
	} {
		ci, err := readCert(c.der)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if ps := certProblems([]*CertInfo{ci}, c.host, x509.NewCertPool()); !hasProblem(ps, c.status, c.what) {
			t.Errorf("%s: %+v", c.name, ps)
		}
	}
	// trusted, for the name, current: nothing to say
	good := makeCert(t, ec, &ec.PublicKey, func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true })
	ci, _ := readCert(good)
	pool := x509.NewCertPool()
	pool.AddCert(ci.parsed)
	if ps := certProblems([]*CertInfo{ci}, "switch.test", pool); len(ps) != 0 {
		t.Errorf("a good certificate: %+v", ps)
	}
	if ci.Hash != "SHA-256" || ci.Key != "ECDSA" || ci.KeyBits != 256 || !ci.SelfSigned {
		t.Errorf("read: %+v", ci)
	}
	// a negative serial number, which crypto/x509 refuses: read all the same
	i := bytes.Index(good, []byte{0x02, 0x01, 0x07})
	neg := append([]byte{}, good...)
	neg[i+2] = 0xf9
	if _, err := x509.ParseCertificate(neg); err == nil {
		t.Error("crypto/x509 took a negative serial number: the test is void")
	}
	ci, err = readCert(neg)
	if err != nil || ci.Malformed == "" || ci.Subject != "switch" || ci.Hash != "SHA-256" || ci.NotAfter.IsZero() || !ci.SelfSigned {
		t.Errorf("malformed: %+v, %v", ci, err)
	}
}

// the probe against crypto/tls: every version and cipher it is set to
func TestTLSEnumerate(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der := makeCert(t, k, &k.PublicKey, func(*x509.Certificate) {})
	serve := func(cfg *tls.Config) func(net.Conn) {
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}
		return func(c net.Conn) { tls.Server(c, cfg).Handshake() }
	}
	ctx := context.Background()
	quiet := func(string) {}
	dial, port := fakeTCP(t, serve(&tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, tls.TLS_RSA_WITH_AES_128_CBC_SHA}}))
	of := tlsEnumerate(ctx, dial, "switch.test", time.Second, quiet)
	if len(of) != 1 || of[0].Version != "TLS 1.0" || len(of[0].Ciphers) != 2 {
		t.Fatalf("offers %+v", of)
	}
	if ps := tlsProblems(of); !hasProblem(ps, DPTFail, "nothing newer than TLS 1.0") || !hasProblem(ps, DPTFail, "3DES") {
		t.Errorf("problems %+v", ps)
	}
	b := browserVerdicts(of, nil)
	if len(b) != 3 || b[0].Status != DPTFail || !strings.Contains(b[1].Note, "enable-deprecated") || !strings.Contains(b[2].Browser, "IE mode") {
		t.Errorf("browsers %+v", b)
	}
	r, err := RunCert(ctx, "127.0.0.1", CertOptions{Port: port, Timeout: time.Second, Roots: x509.NewCertPool()})
	if err != nil || r.Status != DPTFail || len(r.Chain) != 1 {
		t.Fatalf("run %+v, %v", r, err)
	}
	var buf bytes.Buffer
	RenderCert(&buf, r, false)
	for _, w := range []string{"TLS 1.0", "self-signed", "fix:", "Firefox", "CERTIFICATE WARN   TLS FAIL"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("lacks %q:\n%s", w, buf.String())
		}
	}
	// a new one: TLS 1.3 only, its certificate read through it
	dial, _ = fakeTCP(t, serve(&tls.Config{MinVersion: tls.VersionTLS13}))
	a, chain, err := tlsCerts(ctx, dial, "switch.test", time.Second)
	if err != nil || a.Version != verTLS13 || len(chain) != 1 || chain[0].Subject != "switch" {
		t.Errorf("TLS 1.3: %+v %v %v", a, chain, err)
	}
	if b := browserVerdicts(tlsEnumerate(ctx, dial, "", time.Second, quiet), nil); len(b) != 2 || b[0].Status != DPTOK || b[1].Status != DPTOK {
		t.Errorf("browsers for TLS 1.3: %+v", b)
	}
}

// a server that does not answer TLS 1.2 and 1.3: dpt says it cannot tell,
// not that there is nothing newer than 1.0; one lost answer changes nothing
func TestTLSSilence(t *testing.T) {
	defer func(d time.Duration) { tlsRetryWait = d }(tlsRetryWait)
	tlsRetryWait = time.Millisecond
	cs := []TLSCipherInfo{{Name: "TLS_RSA_WITH_AES_128_CBC_SHA", Status: DPTWarn}}
	of := []TLSOffer{{Version: "TLS 1.2", ver: verTLS12, Partial: "no answer"}, {Version: "TLS 1.0", ver: verTLS10, Ciphers: cs}}
	ps := tlsProblems(of)
	if hasProblem(ps, DPTFail, "nothing newer") || !hasProblem(ps, DPTWarn, "could not tell whether it takes TLS 1.2") {
		t.Errorf("problems %+v", ps)
	}
	if b := browserVerdicts(of, nil); b != nil {
		t.Errorf("a verdict without knowing TLS 1.2: %+v", b)
	}
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der := makeCert(t, k, &k.PublicKey, func(*x509.Certificate) {})
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	var n atomic.Int32
	dial, _ := fakeTCP(t, func(c net.Conn) {
		if n.Add(1)%3 == 1 { // every third connection: nothing
			io.Copy(io.Discard, c)
			return
		}
		tls.Server(c, cfg).Handshake()
	})
	got := tlsEnumerate(context.Background(), dial, "switch.test", 150*time.Millisecond, func(string) {})
	if len(got) != 2 || got[0].ver != verTLS13 || got[1].ver != verTLS12 || len(got[0].Ciphers) != 3 || got[1].Partial != "" {
		t.Errorf("with lost answers: %+v", got)
	}
}

// a server of SSL 3.0 only, with DHE: it hangs up on anything newer
func TestTLSProbeSSL3(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := makeCert(t, ec, &ec.PublicKey, func(*x509.Certificate) {})
	dial, _ := fakeTCP(t, func(c net.Conn) {
		var h [5]byte
		if _, err := io.ReadFull(c, h[:]); err != nil {
			return
		}
		b := make([]byte, binary.BigEndian.Uint16(h[3:]))
		io.ReadFull(c, b)
		if b[4] != 3 || b[5] != 0 || !bytes.Contains(b, []byte{0x00, 0x16}) {
			c.Write([]byte{21, 3, 0, 0, 2, 2, 40})
			return
		}
		msg := func(t byte, m []byte) []byte { return append([]byte{t, 0, byte(len(m) >> 8), byte(len(m))}, m...) }
		hello := append(append([]byte{3, 0}, make([]byte, 32)...), 0, 0x00, 0x16, 0)
		cert := append([]byte{0, byte(len(der) >> 8), byte(len(der))}, der...)
		cert = append([]byte{0, byte(len(cert) >> 8), byte(len(cert))}, cert...)
		p := bytes.Repeat([]byte{0xff}, 64) // a 512-bit group
		ske := vec16(nil, p)
		all := append(append(append(msg(2, hello), msg(11, cert)...), msg(12, ske)...), msg(14, nil)...)
		for len(all) > 0 { // in small records: put together again
			n := min(len(all), 100)
			c.Write(vec16([]byte{22, 3, 0}, all[:n]))
			all = all[n:]
		}
		io.Copy(io.Discard, c)
	})
	a, err := tlsBest(context.Background(), dial, "switch.test", time.Second)
	if err != nil || a.Version != verSSL30 || a.DHBits != 512 || len(a.Certs) != 1 {
		t.Fatalf("SSL 3.0: %+v, %v", a, err)
	}
	of := []TLSOffer{{Version: "SSL 3.0", ver: verSSL30, Ciphers: []TLSCipherInfo{{Name: tlsCipherName(a.Cipher), Status: DPTFail}}}}
	for _, b := range browserVerdicts(of, nil) {
		if b.Status != DPTFail {
			t.Errorf("a browser with SSL 3.0: %+v", b)
		}
	}
}

func TestTLSProbeNotTLS(t *testing.T) {
	dial, port := fakeTCP(t, func(c net.Conn) { io.WriteString(c, "SSH-2.0-x\r\n"); io.Copy(io.Discard, c) })
	if _, err := tlsBest(context.Background(), dial, "", time.Second); err != errNotTLS {
		t.Errorf("got %v", err)
	}
	r, err := RunCert(context.Background(), "127.0.0.1", CertOptions{Port: port, Timeout: time.Second})
	if err != nil || !strings.Contains(r.Error, "not with TLS") {
		t.Errorf("%+v %v", r, err)
	}
	// whatever is sent: an error, never a panic
	for i := 0; i < 2000; i++ {
		b := make([]byte, 300)
		rand.Read(b)
		copy(b, []byte{22, 3, 1, 0, 200, byte(2 + i%13), 0, 0, byte(i)})
		readTLSAnswer(bytes.NewReader(b))
		(&SSHInfo{}).parseKexInit(append([]byte{20}, b...))
		readCert(b)
	}
}

func TestSSHProbe(t *testing.T) {
	server := func(banner string, lists ...string) func(net.Conn) {
		return func(c net.Conn) {
			io.WriteString(c, banner+"\r\n")
			b := append([]byte{20}, make([]byte, 16)...)
			for _, l := range lists {
				b = append(binary.BigEndian.AppendUint32(b, uint32(len(l))), l...)
			}
			b = append(b, 0, 0, 0, 0, 0)
			pad := 8
			c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b)+1+pad)), byte(pad)))
			c.Write(append(b, make([]byte, pad)...))
			io.Copy(io.Discard, c)
		}
	}
	ctx := context.Background()
	dial, _ := fakeTCP(t, server("SSH-2.0-Cisco-1.25", "diffie-hellman-group1-sha1", "ssh-rsa", "aes128-cbc,3des-cbc", "aes128-cbc,3des-cbc",
		"hmac-sha1,hmac-md5", "hmac-sha1,hmac-md5", "none", "none", "", ""))
	s := sshProbe(ctx, dial, time.Second)
	if s == nil || !hasProblem(s.Problems, DPTFail, "group1-sha1") || !hasProblem(s.Problems, DPTFail, "aes128-cbc, 3des-cbc") || !hasProblem(s.Problems, DPTFail, "ssh-rsa") {
		t.Fatalf("an old Cisco: %+v", s)
	}
	if w := "ssh -o KexAlgorithms=+diffie-hellman-group1-sha1 -o HostKeyAlgorithms=+ssh-rsa -o Ciphers=+aes128-cbc"; s.Client != w {
		t.Errorf("client %q, want %q", s.Client, w)
	}
	dial, _ = fakeTCP(t, server("SSH-2.0-OpenSSH_10.0", "curve25519-sha256", "ssh-ed25519", "aes256-gcm@openssh.com", "aes256-gcm@openssh.com",
		"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""))
	if s := sshProbe(ctx, dial, time.Second); s == nil || len(s.Problems) != 0 || s.Client != "" {
		t.Errorf("a current one: %+v", s)
	}
	dial, _ = fakeTCP(t, server("SSH-2.0-old", "diffie-hellman-group14-sha1", "ssh-dss", "aes128-ctr", "aes128-ctr", "hmac-sha1", "hmac-sha1", "none", "none", "", ""))
	if s := sshProbe(ctx, dial, time.Second); s == nil || !strings.Contains(s.Client, "cannot get in") {
		t.Errorf("DSA only: %+v", s)
	}
	dial, _ = fakeTCP(t, func(c net.Conn) { io.WriteString(c, "SSH-1.5-Cisco\n"); io.Copy(io.Discard, c) })
	if s := sshProbe(ctx, dial, time.Second); s == nil || !hasProblem(s.Problems, DPTFail, "protocol 1") {
		t.Errorf("SSH 1: %+v", s)
	}
}

func TestRDPProbe(t *testing.T) {
	// answers a request by what it asks for
	server := func(answer func(p uint32) (typ byte, v uint32)) func(net.Conn) {
		return func(c net.Conn) {
			b := make([]byte, 19)
			if _, err := io.ReadFull(c, b); err != nil {
				return
			}
			typ, v := answer(binary.LittleEndian.Uint32(b[15:]))
			if typ == 0 { // from before negotiation
				c.Write([]byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0})
				return
			}
			r := []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, typ, 0, 8, 0, 0, 0, 0, 0}
			binary.LittleEndian.PutUint32(r[15:], v)
			c.Write(r)
		}
	}
	ctx := context.Background()
	dial, _ := fakeTCP(t, server(func(p uint32) (byte, uint32) {
		if p&rdpNLA != 0 {
			return 2, rdpNLA
		}
		return 3, 5 // HYBRID_REQUIRED_BY_SERVER
	}))
	if r := rdpProbe(ctx, dial, "", "127.0.0.1", time.Second); r == nil || !r.NLAOnly || r.Old || len(r.Problems) != 0 {
		t.Errorf("NLA required: %+v", r)
	}
	dial, _ = fakeTCP(t, server(func(uint32) (byte, uint32) { return 0, 0 }))
	if r := rdpProbe(ctx, dial, "", "127.0.0.1", time.Second); r == nil || !r.Old || r.TLS || !hasProblem(r.Problems, DPTFail, "old RDP encryption") {
		t.Errorf("Windows XP: %+v", r)
	}
	dial, _ = fakeTCP(t, func(c net.Conn) { io.WriteString(c, "hello there, not RDP at all") })
	if r := rdpProbe(ctx, dial, "", "127.0.0.1", time.Second); r != nil {
		t.Errorf("not RDP: %+v", r)
	}
}

func TestVNCAndTelnetProbe(t *testing.T) {
	ctx := context.Background()
	vnc := func(version string, rest ...byte) *VNCInfo {
		dial, _ := fakeTCP(t, func(c net.Conn) {
			io.WriteString(c, "RFB "+version+"\n")
			io.ReadFull(c, make([]byte, 12))
			c.Write(rest)
			io.Copy(io.Discard, c)
		})
		return vncProbe(ctx, dial, time.Second)
	}
	if r := vnc("003.008", 2, 1, 2); r == nil || !hasProblem(r.Problems, DPTFail, "no password") || !hasProblem(r.Problems, DPTWarn, "no encryption") {
		t.Errorf("no password: %+v", r)
	}
	if r := vnc("003.003", 0, 0, 0, 2); r == nil || len(r.Types) != 1 || r.Types[0] != "VNC password" {
		t.Errorf("3.3: %+v", r)
	}
	if r := vnc("003.008", 1, 19); r == nil || len(r.Problems) != 0 {
		t.Errorf("VeNCrypt: %+v", r)
	}
	if r := vnc("003.008", append([]byte{0, 0, 0, 0, 8}, "too many"...)...); r == nil || r.Refused != "too many" {
		t.Errorf("refused: %+v", r)
	}
	dial, _ := fakeTCP(t, func(c net.Conn) { c.Write([]byte{telIAC, telDO, 24}); io.Copy(io.Discard, c) })
	if !telnetProbe(ctx, dial, time.Second) {
		t.Error("telnet that only negotiates")
	}
}

func TestParseCertTarget(t *testing.T) {
	for _, c := range []struct {
		in   string
		host string
		port int
	}{
		{"switch", "switch", 443}, {"switch:8443", "switch", 8443}, {"switch 8443", "switch", 8443}, {"https://switch/login", "switch", 443},
		{"https://switch:4443/", "switch", 4443}, {"[fe80::1]:444", "fe80::1", 444}, {"2001:db8::1", "2001:db8::1", 443},
	} {
		h, p, err := ParseCertTarget(strings.Fields(c.in))
		if err != nil || h != c.host || p != c.port {
			t.Errorf("%q: %q %d %v", c.in, h, p, err)
		}
	}
	for _, in := range []string{"", "a b c", "a:0", "a:99999", "a:1 2", "a x"} {
		if _, _, err := ParseCertTarget(strings.Fields(in)); err == nil {
			t.Errorf("%q: no error", in)
		}
	}
	for _, st := range []DPTArgStyle{DPTStyleUnix, DPTStyleWindows} {
		c, err := ParseDPTArgs([]string{"certificate", "switch:8443"}, st)
		if err != nil || c.Mode != "certificate" || c.Target != "switch" || c.ConnectPort != 8443 {
			t.Errorf("certificate: %+v %v", c, err)
		}
		if c, err := ParseDPTArgs([]string{"cert", "switch"}, st); err != nil || c.Mode != "certificate" || c.ConnectPort != 443 {
			t.Errorf("cert: %+v %v", c, err)
		}
		if c, err := ParseDPTArgs([]string{"features", "switch"}, st); err != nil || c.Mode != "features" || c.Target != "switch" {
			t.Errorf("features: %+v %v", c, err)
		}
		if _, err := ParseDPTArgs([]string{"features"}, st); err == nil {
			t.Error("features with no host")
		}
	}
}

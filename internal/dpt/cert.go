// SPDX-License-Identifier: MIT

package dpt

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// certificate <host>[:port]: the certificate and the TLS of a server,
// looked at closely: what is wrong, how to put it right, and which
// browser still opens it.

// CertInfo is one certificate.
type CertInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	Names      []string  `json:"names,omitempty"` // subjectAltName
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	SigAlg     string    `json:"signature_algorithm"`
	Hash       string    `json:"signature_hash"` // MD5, SHA-1, SHA-256...
	Key        string    `json:"key"`            // RSA, ECDSA...
	KeyBits    int       `json:"key_bits,omitempty"`
	SelfSigned bool      `json:"self_signed"`
	SHA256     string    `json:"sha256_fingerprint"`
	Malformed  string    `json:"malformed,omitempty"` // why a strict reader refuses it
	parsed     *x509.Certificate
}

// CertProblem is one thing wrong, and what to do about it.
type CertProblem struct {
	Status string `json:"status"` // WARN or FAIL
	What   string `json:"what"`
	Fix    string `json:"fix,omitempty"`
}

// the parts of a certificate, read leniently: old devices make ones that
// crypto/x509 refuses (a negative serial number, for one)
type looseCert struct {
	TBS struct {
		Raw      asn1.RawContent
		Version  int `asn1:"optional,explicit,default:0,tag:0"`
		Serial   *big.Int
		Sig      pkix.AlgorithmIdentifier
		Issuer   asn1.RawValue
		Validity struct{ NotBefore, NotAfter time.Time }
		Subject  asn1.RawValue
		SPKI     struct {
			Alg pkix.AlgorithmIdentifier
			Key asn1.BitString
		}
	}
	Sig   pkix.AlgorithmIdentifier
	Value asn1.BitString
}

var certSigs = map[string][2]string{
	"1.2.840.113549.1.1.2": {"MD2 with RSA", "MD2"}, "1.2.840.113549.1.1.4": {"MD5 with RSA", "MD5"},
	"1.2.840.113549.1.1.5": {"SHA-1 with RSA", "SHA-1"}, "1.3.14.3.2.29": {"SHA-1 with RSA", "SHA-1"},
	"1.2.840.113549.1.1.11": {"SHA-256 with RSA", "SHA-256"}, "1.2.840.113549.1.1.12": {"SHA-384 with RSA", "SHA-384"},
	"1.2.840.113549.1.1.13": {"SHA-512 with RSA", "SHA-512"}, "1.2.840.113549.1.1.10": {"RSA-PSS", ""},
	"1.2.840.10045.4.1": {"ECDSA with SHA-1", "SHA-1"}, "1.2.840.10045.4.3.2": {"ECDSA with SHA-256", "SHA-256"},
	"1.2.840.10045.4.3.3": {"ECDSA with SHA-384", "SHA-384"}, "1.2.840.10045.4.3.4": {"ECDSA with SHA-512", "SHA-512"},
	"1.2.840.10040.4.3": {"DSA with SHA-1", "SHA-1"}, "1.3.101.112": {"Ed25519", "SHA-512"},
}

var certKeys = map[string]string{
	"1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "ECDSA", "1.2.840.10040.4.1": "DSA", "1.3.101.112": "Ed25519",
}

func certName(n pkix.Name) string {
	if n.CommonName != "" {
		return Safe(n.CommonName)
	}
	return Safe(n.String())
}

// readCert reads one certificate.
func readCert(der []byte) (*CertInfo, error) {
	fp := sha256.Sum256(der)
	c := &CertInfo{SHA256: strings.ToUpper(strings.Trim(strings.ReplaceAll(fmt.Sprintf("% x", fp[:]), " ", ":"), ":"))}
	p, perr := x509.ParseCertificate(der)
	if perr == nil {
		c.parsed = p
		c.Subject, c.Issuer = certName(p.Subject), certName(p.Issuer)
		c.NotBefore, c.NotAfter = p.NotBefore, p.NotAfter
		for _, n := range p.DNSNames {
			c.Names = append(c.Names, Safe(n))
		}
		for _, ip := range p.IPAddresses {
			c.Names = append(c.Names, ip.String())
		}
		c.SelfSigned = string(p.RawSubject) == string(p.RawIssuer)
		switch k := p.PublicKey.(type) {
		case *rsa.PublicKey:
			c.Key, c.KeyBits = "RSA", k.N.BitLen()
		case *ecdsa.PublicKey:
			c.Key, c.KeyBits = "ECDSA", k.Curve.Params().BitSize
		}
		c.SigAlg = p.SignatureAlgorithm.String()
	}
	var l looseCert
	if _, err := asn1.Unmarshal(der, &l); err != nil {
		if perr != nil {
			return nil, fmt.Errorf("cannot read the certificate: %s", Safe(perr.Error()))
		}
		return c, nil
	}
	if s, ok := certSigs[l.Sig.Algorithm.String()]; ok {
		c.SigAlg, c.Hash = s[0], s[1]
	}
	if c.SigAlg == "RSA-PSS" && p != nil {
		switch p.SignatureAlgorithm {
		case x509.SHA256WithRSAPSS:
			c.Hash = "SHA-256"
		case x509.SHA384WithRSAPSS:
			c.Hash = "SHA-384"
		case x509.SHA512WithRSAPSS:
			c.Hash = "SHA-512"
		}
	}
	if c.SigAlg == "" {
		c.SigAlg = l.Sig.Algorithm.String()
	}
	if c.Key == "" {
		if c.Key = certKeys[l.TBS.SPKI.Alg.Algorithm.String()]; c.Key == "" {
			c.Key = l.TBS.SPKI.Alg.Algorithm.String()
		}
		var k struct {
			N *big.Int
			E *big.Int
		}
		if c.Key == "RSA" {
			if _, err := asn1.Unmarshal(l.TBS.SPKI.Key.Bytes, &k); err == nil && k.N != nil {
				c.KeyBits = k.N.BitLen()
			}
		}
	}
	if perr != nil {
		c.Malformed = Safe(strings.TrimPrefix(perr.Error(), "x509: "))
		c.NotBefore, c.NotAfter = l.TBS.Validity.NotBefore, l.TBS.Validity.NotAfter
		c.SelfSigned = string(l.TBS.Subject.FullBytes) == string(l.TBS.Issuer.FullBytes)
		for _, x := range []struct {
			raw asn1.RawValue
			to  *string
		}{{l.TBS.Subject, &c.Subject}, {l.TBS.Issuer, &c.Issuer}} {
			var seq pkix.RDNSequence
			if _, err := asn1.Unmarshal(x.raw.FullBytes, &seq); err == nil {
				var n pkix.Name
				n.FillFromRDNSequence(&seq)
				*x.to = certName(n)
			}
		}
	}
	return c, nil
}

// certProblems judges a server's certificates.  host is what was asked
// for: the name, or the address, the certificate should be for.
func certProblems(chain []*CertInfo, host string, roots *x509.CertPool) []CertProblem {
	if len(chain) == 0 {
		return []CertProblem{{DPTFail, "it sent no certificate", "give the server a certificate"}}
	}
	var out []CertProblem
	add := func(st, what, fix string) { out = append(out, CertProblem{st, what, fix}) }
	leaf := chain[0]
	const reissue = "make a new key and certificate (RSA 2048 or ECDSA P-256, signed with SHA-256)"
	if leaf.Malformed != "" {
		add(DPTWarn, "malformed: "+leaf.Malformed, "newer programs refuse it: "+reissue)
	}
	now := time.Now()
	switch {
	case now.After(leaf.NotAfter):
		add(DPTFail, CertExpiryWords(leaf.NotAfter), "renew it; on a device, generate a new certificate in its management page or command line")
	case now.Before(leaf.NotBefore):
		add(DPTFail, "not valid until "+leaf.NotBefore.Format("2006-01-02"), "check the device's clock was right when it made the certificate (give it NTP), then make a new one")
	case CertExpiring(leaf.NotAfter):
		add(DPTWarn, CertExpiryWords(leaf.NotAfter), "renew it before then")
	}
	for i, c := range chain {
		if i > 0 && c.SelfSigned {
			continue // a root: trusted for being in the list, not for its signature
		}
		who := ""
		if i > 0 {
			who = "the intermediate " + c.Subject + ": "
		}
		switch c.Hash {
		case "MD2", "MD5":
			add(DPTFail, who+"signed with "+c.Hash+": forgeable", reissue)
		case "SHA-1":
			if c.SelfSigned {
				add(DPTWarn, "signed with SHA-1: obsolete, and some clients refuse it", reissue)
			} else {
				add(DPTFail, who+"signed with SHA-1: browsers refuse it", reissue)
			}
		}
		if (c.Key == "RSA" || c.Key == "DSA") && c.KeyBits > 0 && c.KeyBits < 2048 {
			st := DPTWarn
			if c.KeyBits < 1024 {
				st = DPTFail
			}
			add(st, fmt.Sprintf("%s%s key of %d bits: too short", who, c.Key, c.KeyBits), reissue)
		} else if c.Key == "DSA" {
			add(DPTFail, who+"a DSA key: no current browser takes it", reissue)
		}
	}
	if leaf.parsed == nil {
		return out
	}
	// for this name?
	if err := leaf.parsed.VerifyHostname(host); err != nil {
		names := strings.Join(leaf.Names, ", ")
		fix := "make a certificate with " + host + " in its subjectAltName"
		if names == "" {
			names = "no names (only the old CN field, " + leaf.Subject + ", which browsers ignore)"
		} else {
			fix = "use a name it has, or " + fix
		}
		if len(names) > 200 {
			names = fmt.Sprintf("%d other names", len(leaf.Names))
		}
		add(DPTWarn, "not for "+host+": it has "+names, fix)
	}
	// signed by someone trusted?  Dates and names are judged above.
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		if c.parsed != nil {
			inter.AddCert(c.parsed)
		}
	}
	at := now
	if now.After(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		at = leaf.NotAfter.Add(-time.Minute)
	}
	if _, err := leaf.parsed.Verify(x509.VerifyOptions{Intermediates: inter, Roots: roots, CurrentTime: at}); err != nil {
		switch {
		case leaf.SelfSigned:
			add(DPTWarn, "self-signed: nobody vouches for it", "give it a certificate from your own CA, or from a public one if it has a public name; or, once its SHA-256 fingerprint matches what the device itself shows, add it to your machines' trusted certificates")
		case len(chain) == 1:
			fix := "send the whole chain: the server's certificate, then " + leaf.Issuer
			if u := leaf.parsed.IssuingCertificateURL; len(u) > 0 {
				fix += " (at " + Safe(u[0]) + ")"
			}
			add(DPTWarn, "its issuer, "+leaf.Issuer+", is not known here, and the server did not send it: the intermediate is missing, or it is a private CA", fix+"; for a private CA, trust its root on your machines")
		default:
			add(DPTWarn, "not trusted here: "+Safe(strings.TrimPrefix(err.Error(), "x509: ")), "for a private CA, trust its root on your machines; otherwise check the chain the server sends")
		}
	}
	return out
}

// ---------------------------------------------------------------- dialing

type dialFunc = func(context.Context) (net.Conn, error)

func tcpDial(ip string, port int, timeout time.Duration) dialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	}
}

// tlsCerts is the server's best version and its certificates, whatever
// the version.  A server may send another certificate with TLS 1.2.
func tlsCerts(ctx context.Context, dial dialFunc, name string, timeout time.Duration) (*tlsAnswer, []*CertInfo, error) {
	best, err := tlsBest(ctx, dial, name, timeout)
	if err != nil {
		return nil, nil, err
	}
	ders := best.Certs
	if len(ders) == 0 && best.Version >= verTLS13 {
		// TLS 1.3 encrypts them: ask with a real handshake, then with 1.2
		if c, err := dial(ctx); err == nil {
			tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: name, MinVersion: tls.VersionTLS13})
			c.SetDeadline(time.Now().Add(timeout))
			if tc.HandshakeContext(ctx) == nil {
				for _, p := range tc.ConnectionState().PeerCertificates {
					ders = append(ders, p.Raw)
				}
			}
			c.Close()
		}
		if len(ders) == 0 {
			if a, err := tlsAsk(ctx, dial, tlsHello{max: verTLS12, ciphers: cipherIDs(tlsCiphers), name: name}, timeout); err == nil {
				ders = a.Certs
			}
		}
	}
	var chain []*CertInfo
	for i, d := range ders {
		c, err := readCert(d)
		if err != nil {
			if i == 0 {
				return best, nil, err
			}
			continue
		}
		chain = append(chain, c)
	}
	return best, chain, nil
}

// ---------------------------------------------------------------- browsers

// CertBrowsersChecked is when the browsers' rules below were read: Chrome
// and Firefox from their source, Windows from Microsoft's documentation.
const CertBrowsersChecked = "2026-12-16"

// BrowserVerdict is whether one browser opens the page.
type BrowserVerdict struct {
	Browser string `json:"browser"`
	Status  string `json:"status"`
	Note    string `json:"note"`
}

// what current Chrome (and Edge, the same engine) offers with TLS 1.2
var chromeCiphers = []uint16{0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca9, 0xcca8, 0xc027, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}

// and Firefox; with TLS 1.0 and 1.1 turned on it adds 3DES
var firefoxCiphers = []uint16{0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}

// what Windows' own TLS (Edge's IE mode) can do with TLS 1.0 to 1.2
var schannelCiphers = []uint16{0xc02b, 0xc02c, 0xc02f, 0xc030, 0xc023, 0xc024, 0xc027, 0xc028, 0xc009, 0xc00a, 0xc013, 0xc014,
	0x009e, 0x009f, 0x009c, 0x009d, 0x003c, 0x003d, 0x002f, 0x0035}

// tlsShares: the server takes one of ids with a version from min up to
// TLS 1.2, or TLS 1.3.
func tlsShares(offers []TLSOffer, min uint16, ids []uint16) bool {
	for _, o := range offers {
		if o.ver == verTLS13 && len(o.Ciphers) > 0 {
			return true
		}
		if o.ver < min {
			continue
		}
		for _, c := range o.Ciphers {
			for _, id := range ids {
				if tlsCipherName(id) == c.Name {
					return true
				}
			}
		}
	}
	return false
}

// browserVerdicts says which browsers can agree on TLS with the server,
// and what to turn on for those that cannot.
func browserVerdicts(offers []TLSOffer, problems []CertProblem) []BrowserVerdict {
	if len(offers) == 0 {
		return nil
	}
	for _, o := range offers {
		if len(o.Ciphers) == 0 && o.ver >= verTLS12 && !tlsShares(offers, verTLS12, chromeCiphers) {
			return nil // a version that matters did not answer: no verdict
		}
	}
	ok := func(b string) BrowserVerdict {
		if len(problems) > 0 {
			for _, p := range problems {
				if !strings.HasPrefix(p.What, "expires") {
					return BrowserVerdict{b, DPTWarn, "connects, with a certificate warning or a refusal (see above)"}
				}
			}
		}
		return BrowserVerdict{b, DPTOK, "opens it"}
	}
	var out []BrowserVerdict
	const chrome = "Chrome, Edge"
	if tlsShares(offers, verTLS12, chromeCiphers) {
		out = append(out, ok(chrome))
	} else {
		out = append(out, BrowserVerdict{chrome, DPTFail, "cannot: needs TLS 1.2 without DHE or 3DES; no setting brings the old ones back"})
	}
	dhe := []uint16{0x0033, 0x0039}
	old := append([]uint16{0x000a}, firefoxCiphers...)
	const ff = "Firefox"
	const dep = "security.tls.version.enable-deprecated = true"
	const dh = "security.ssl3.dhe_rsa_aes_128_sha and _256_sha = true"
	warn := " (about:config; use a separate profile, only for such devices)"
	switch {
	case tlsShares(offers, verTLS12, firefoxCiphers):
		out = append(out, ok(ff))
	case tlsShares(offers, verTLS10, old):
		out = append(out, BrowserVerdict{ff, DPTWarn, "after " + dep + warn})
	case tlsShares(offers, verTLS12, dhe):
		out = append(out, BrowserVerdict{ff, DPTWarn, "after " + dh + warn})
	case tlsShares(offers, verTLS10, dhe):
		out = append(out, BrowserVerdict{ff, DPTWarn, "after " + dep + ", " + dh + warn})
	default:
		out = append(out, BrowserVerdict{ff, DPTFail, "cannot: it no longer has these versions or ciphers"})
	}
	const ie = "Edge, IE mode"
	switch {
	case tlsShares(offers, verTLS12, chromeCiphers):
		// plain Edge opens it
	case tlsShares(offers, verTLS12, schannelCiphers):
		out = append(out, BrowserVerdict{ie, DPTWarn, "may: it uses Windows' own TLS"})
	case tlsShares(offers, verTLS10, schannelCiphers):
		out = append(out, BrowserVerdict{ie, DPTWarn, "may: it uses Windows' own TLS; Windows 11 needs TLS 1.0/1.1 turned on first (registry, SCHANNEL\\Protocols)"})
	}
	return out
}

// ---------------------------------------------------------------- the run

// CertOptions is one certificate run.
type CertOptions struct {
	Port     int // 0: 443
	Timeout  time.Duration
	Family   int
	Roots    *x509.CertPool // nil: the system's
	Live     *Live
	Resolver *net.Resolver
}

// CertReport is a certificate run.
type CertReport struct {
	Target   DPTTarget        `json:"target"`
	Port     int              `json:"port"`
	Error    string           `json:"error,omitempty"`
	Chain    []*CertInfo      `json:"chain,omitempty"`
	Problems []CertProblem    `json:"problems,omitempty"`
	Offers   []TLSOffer       `json:"tls,omitempty"`
	TLSFixes []CertProblem    `json:"tls_problems,omitempty"`
	Browsers []BrowserVerdict `json:"browsers,omitempty"`
	Status   string           `json:"status"`
}

// ParseCertTarget reads host, host:port, [v6]:port, an https:// address,
// or host port.
func ParseCertTarget(words []string) (host string, port int, err error) {
	const use = "certificate <host>[:port] (443 when no port is given; rdp's 3389 too)"
	if len(words) < 1 || len(words) > 2 {
		return "", 0, errors.New(use)
	}
	host = words[0]
	if strings.Contains(host, "://") {
		u, err := url.Parse(host)
		if err != nil || u.Host == "" {
			return "", 0, errors.New(use)
		}
		host = u.Host
	}
	ps := ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, ps = h, p
	}
	if len(words) == 2 {
		if ps != "" {
			return "", 0, errors.New(use)
		}
		ps = words[1]
	}
	host, port = strings.Trim(host, "[]"), 443
	if ps != "" {
		if port, err = strconv.Atoi(ps); err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("certificate: port %q: a number from 1 to 65535", Printable(ps))
		}
	}
	if host == "" {
		return "", 0, errors.New(use)
	}
	return host, port, nil
}

// RunCert looks at the certificate and TLS of target.
func RunCert(ctx context.Context, target string, o CertOptions) (*CertReport, error) {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Port == 0 {
		o.Port = 443
	}
	r := &CertReport{Target: DPTTarget{Input: target}, Port: o.Port, Status: DPTFail}
	o.Live.Set("cert", "looking up "+Safe(target))
	defer o.Live.Drop("cert")
	look, cancel := context.WithTimeout(ctx, o.Timeout)
	ips, err := DPTResolve(look, target, o.Family, o.Resolver)
	cancel()
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		r.Target.Addresses = append(r.Target.Addresses, ip.String())
	}
	ip := ips[0].String()
	r.Target.Tested = []string{ip}
	name := strings.TrimSuffix(target, ".")
	if net.ParseIP(name) != nil {
		name = ""
	}
	dial := tcpDial(ip, o.Port, o.Timeout)
	if o.Port == 3389 {
		dial = rdpTLSDial(dial, o.Timeout)
	}
	o.Live.Set("cert", fmt.Sprintf("asking %s port %d for its certificate", ip, o.Port))
	found, chain, err := tlsCerts(ctx, dial, name, o.Timeout)
	if err != nil && chain == nil && len(r.Chain) == 0 {
		var refused errTLSRefused
		switch {
		case errors.Is(err, errNotTLS):
			r.Error = fmt.Sprintf("port %d answers, but not with TLS: there is no certificate", o.Port)
		case errors.As(err, &refused):
			r.Error = "no TLS to be had: " + refused.why
		default:
			r.Error, _ = smtpDialWhy(err, o.Port, o.Timeout)
		}
		return r, nil
	}
	r.Chain = chain
	host := name
	if host == "" {
		host = ip
	}
	r.Problems = certProblems(chain, host, o.Roots)
	r.Offers = tlsEnumerate(ctx, dial, name, o.Timeout, func(s string) { o.Live.Set("cert", "ciphers: "+s) })
	if ctx.Err() != nil {
		return nil, errors.New("interrupted")
	}
	// the first hello was answered: a refusal of that version since is a
	// limit on connections, not the truth
	if found != nil && !slices.ContainsFunc(r.Offers, func(of TLSOffer) bool { return of.ver == found.Version }) {
		c := TLSCipherInfo{Name: tlsCipherName(found.Cipher), DHBits: found.DHBits}
		c.Status, c.Why = tlsCipherGrade(c.Name)
		r.Offers = append(r.Offers, TLSOffer{Version: TLSVersionWord(found.Version), ver: found.Version,
			Ciphers: []TLSCipherInfo{c}, Partial: "refused when asked again"})
		slices.SortFunc(r.Offers, func(a, b TLSOffer) int { return int(b.ver) - int(a.ver) })
	}
	r.TLSFixes = tlsProblems(r.Offers)
	r.Browsers = browserVerdicts(r.Offers, r.Problems)
	r.Status = DPTOK
	for _, l := range [][]CertProblem{r.Problems, r.TLSFixes} {
		for _, p := range l {
			if dptRank(p.Status) > dptRank(r.Status) {
				r.Status = p.Status
			}
		}
	}
	return r, nil
}

// tlsProblems judges the versions and ciphers a server takes.
func tlsProblems(offers []TLSOffer) []CertProblem {
	if len(offers) == 0 {
		return nil
	}
	var out []CertProblem
	// what did not answer is not known: say so, and draw nothing from it
	var silent []string
	var known []TLSOffer
	unsure := false // a newer version than the best one found may be there
	for _, o := range offers {
		if len(o.Ciphers) > 0 {
			known = append(known, o)
			continue
		}
		silent = append(silent, o.Version)
		unsure = unsure || len(known) == 0
	}
	if len(silent) > 0 {
		out = append(out, CertProblem{DPTWarn, "could not tell whether it takes " + strings.Join(silent, ", ") + ": it did not answer",
			"run it again; a firewall, or a limit on new connections, may be in the way"})
	}
	if offers = known; len(offers) == 0 {
		return out
	}
	best := offers[0].ver
	var old []string
	bad, short := map[string]bool{}, 0
	var words []string
	good := false
	for _, o := range offers {
		if o.ver < verTLS12 && len(o.Ciphers) > 0 {
			old = append(old, o.Version)
		}
		for _, c := range o.Ciphers {
			good = good || c.Status == DPTOK
			if c.DHBits > 0 && (short == 0 || c.DHBits < short) {
				short = c.DHBits
			}
			if w, _, _ := strings.Cut(c.Why, ":"); c.Status == DPTFail && !strings.HasPrefix(w, "DH group") && !bad[w] {
				bad[w] = true
				if w == "no certificate" {
					w = "anonymous ones (no certificate)"
				}
				words = append(words, w)
			}
		}
	}
	switch {
	case best < verTLS12 && unsure:
		// said above
	case best < verTLS12:
		out = append(out, CertProblem{DPTFail, "nothing newer than " + offers[0].Version + ": current browsers refuse it",
			"look for newer firmware with TLS 1.2.  If there is none, put a proxy before it (nginx or stunnel on a small Linux box: TLS 1.2 to you, " + offers[0].Version + " to the device), keep its management address on a network only you reach, or manage it by SSH or the console"})
	case len(old) > 0:
		out = append(out, CertProblem{DPTWarn, "still takes " + strings.Join(old, ", "), "turn the old versions off: TLS 1.2 and 1.3 are enough for every current browser"})
	}
	if len(words) > 0 {
		out = append(out, CertProblem{DPTFail, "weak ciphers: " + strings.Join(words, "; "), "turn them off in the server's cipher list"})
	}
	if short > 0 && short < 2048 {
		st := DPTWarn
		if short < 1024 {
			st = DPTFail
		}
		out = append(out, CertProblem{st, fmt.Sprintf("a DH group of %d bits: too short", short), "use ECDHE, or a DH group of 2048 bits or more"})
	}
	if best >= verTLS12 && !good {
		out = append(out, CertProblem{DPTWarn, "no modern cipher (ECDHE with AES-GCM or ChaCha20)", "add ECDHE with AES-GCM to the server's cipher list"})
	}
	return out
}

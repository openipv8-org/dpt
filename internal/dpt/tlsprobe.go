// SPDX-License-Identifier: MIT

package dpt

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// A TLS probe of dpt's own.  Go's crypto/tls has no SSL 3.0, no DHE and
// no export ciphers, which is what old switches, printers and management
// cards offer.  The probe sends a ClientHello and reads what the server
// answers in the clear (its choice of version and cipher, its
// certificates, its DH group), then closes: no keys are agreed, nothing
// is logged in to.

// TLS versions as they are on the wire.
const (
	verSSL30 = 0x0300
	verTLS10 = 0x0301
	verTLS11 = 0x0302
	verTLS12 = 0x0303
	verTLS13 = 0x0304
)

// TLSVersionWord names a version.
func TLSVersionWord(v uint16) string {
	switch v {
	case verSSL30:
		return "SSL 3.0"
	case verTLS10:
		return "TLS 1.0"
	case verTLS11:
		return "TLS 1.1"
	case verTLS12:
		return "TLS 1.2"
	case verTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("version 0x%04x", v)
}

// tlsCipher is one suite; weak says what is wrong with it, "" if nothing.
type tlsCipher struct {
	id   uint16
	name string
}

var tls13Ciphers = []tlsCipher{
	{0x1301, "TLS_AES_128_GCM_SHA256"}, {0x1302, "TLS_AES_256_GCM_SHA384"}, {0x1303, "TLS_CHACHA20_POLY1305_SHA256"},
}

// tlsCiphers are the suites up to TLS 1.2, best first.
var tlsCiphers = []tlsCipher{
	{0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, {0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
	{0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, {0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
	{0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"}, {0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
	{0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"}, {0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"},
	{0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
	{0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"}, {0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"},
	{0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"}, {0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"},
	{0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"}, {0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"},
	{0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}, {0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"},
	{0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"}, {0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"},
	{0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"}, {0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"},
	{0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"}, {0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"},
	{0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"}, {0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"},
	{0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"}, {0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"},
	{0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256"}, {0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256"},
	{0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"}, {0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"},
	{0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"}, {0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"},
	{0x0096, "TLS_RSA_WITH_SEED_CBC_SHA"}, {0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"},
	{0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"}, {0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"},
	{0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"}, {0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"},
	{0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
	{0xc007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"}, {0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"},
	{0x0005, "TLS_RSA_WITH_RC4_128_SHA"}, {0x0004, "TLS_RSA_WITH_RC4_128_MD5"},
	{0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"}, {0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"}, {0x0009, "TLS_RSA_WITH_DES_CBC_SHA"},
	{0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"}, {0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"},
	{0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"}, {0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"},
	{0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"}, {0x003a, "TLS_DH_anon_WITH_AES_256_CBC_SHA"},
	{0x001b, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"}, {0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"},
	{0x0002, "TLS_RSA_WITH_NULL_SHA"}, {0x0001, "TLS_RSA_WITH_NULL_MD5"}, {0x003b, "TLS_RSA_WITH_NULL_SHA256"},
}

func tlsCipherName(id uint16) string {
	for _, l := range [][]tlsCipher{tls13Ciphers, tlsCiphers} {
		for _, c := range l {
			if c.id == id {
				return c.name
			}
		}
	}
	return fmt.Sprintf("cipher 0x%04x", id)
}

// tlsCipherGrade says how good a suite is (OK, WARN, FAIL) and why not.
func tlsCipherGrade(name string) (status, why string) {
	has := func(s string) bool { return strings.Contains(name, s) }
	switch {
	case has("_NULL_"):
		return DPTFail, "no encryption at all"
	case has("_anon_"):
		return DPTFail, "no certificate: anyone can pose as the server"
	case has("EXPORT"):
		return DPTFail, "export grade, 40 bits: broken"
	case has("RC4"):
		return DPTFail, "RC4: broken"
	case has("3DES"):
		return DPTFail, "3DES: 64-bit blocks (Sweet32)"
	case has("_DES_"):
		return DPTFail, "DES, 56 bits: broken"
	case has("_IDEA_"), has("_SEED_"):
		return DPTWarn, "obsolete cipher"
	case strings.HasPrefix(name, "TLS_RSA_"):
		return DPTWarn, "RSA key exchange: no forward secrecy"
	case has("_CBC_"):
		return DPTWarn, "CBC: older design"
	}
	return DPTOK, ""
}

// tlsHello is one ClientHello to send.
type tlsHello struct {
	max     uint16   // the highest version offered
	min     uint16   // with TLS 1.3 offered: the lowest listed
	ciphers []uint16 // in the order to offer
	name    string   // SNI; "" for an address
	bare    bool     // no extensions at all, for servers that choke on them
}

// tlsAnswer is what the server said.
type tlsAnswer struct {
	Version uint16
	Cipher  uint16
	Certs   [][]byte // DER, leaf first (not with TLS 1.3: it encrypts them)
	DHBits  int      // the DHE group's size
}

// errTLSRefused: the server answered, with an alert or by closing, that
// it does not do what was offered.
type errTLSRefused struct{ why string }

func (e errTLSRefused) Error() string { return e.why }

// errNotTLS: what answered is not TLS.
var errNotTLS = errors.New("not TLS")

func u16(b []byte, v int) []byte { return append(b, byte(v>>8), byte(v)) }

// vec16 appends b with a two-byte length before it.
func vec16(dst, b []byte) []byte { return append(u16(dst, len(b)), b...) }

func (h tlsHello) marshal() []byte {
	b := u16(nil, int(min(h.max, verTLS12)))
	rnd := make([]byte, 64)
	rand.Read(rnd)
	b = append(b, rnd[:32]...)
	if h.max >= verTLS13 {
		b = append(append(b, 32), rnd[32:]...) // the compatibility session id
	} else {
		b = append(b, 0)
	}
	var cs []byte
	for _, c := range h.ciphers {
		cs = u16(cs, int(c))
	}
	b = vec16(b, cs)
	b = append(b, 1, 0) // no compression
	if !h.bare && h.max > verSSL30 {
		var x []byte
		ext := func(id int, body []byte) { x = vec16(u16(x, id), body) }
		if h.name != "" {
			ext(0, vec16(nil, vec16([]byte{0}, []byte(h.name))))
		}
		groups := []byte{0, 29, 0, 23, 0, 24, 0, 25, 1, 0, 1, 1} // X25519, P-256, P-384, P-521, ffdhe2048, ffdhe3072
		ext(10, vec16(nil, groups))
		ext(11, []byte{1, 0}) // uncompressed points
		if h.max >= verTLS12 {
			var sig []byte // ECDSA, RSA-PSS, Ed25519, RSA; then SHA-1 and DSA, for old servers
			for _, s := range []int{0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501, 0x0601, 0x0301, 0x0203, 0x0201, 0x0202, 0x0101} {
				sig = u16(sig, s)
			}
			ext(13, vec16(nil, sig))
		}
		if h.max >= verTLS13 {
			var vs []byte
			for v := h.max; v >= max(h.min, verTLS10); v-- {
				vs = u16(vs, int(v))
			}
			ext(43, append([]byte{byte(len(vs))}, vs...))
			key := make([]byte, 32)
			rand.Read(key)
			ext(51, vec16(nil, vec16([]byte{0, 29}, key)))
		}
		b = vec16(b, x)
	}
	hs := append([]byte{1, 0, byte(len(b) >> 8), byte(len(b))}, b...)
	rec := int(verTLS10) // the record's version: 1.0 is what every server takes
	if h.max == verSSL30 {
		rec = verSSL30
	}
	return vec16(u16([]byte{22}, rec), hs)
}

// tlsAsk opens a connection with dial, sends h, and reads the answer.
func tlsAsk(ctx context.Context, dial func(context.Context) (net.Conn, error), h tlsHello, timeout time.Duration) (*tlsAnswer, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(h.marshal()); err != nil {
		return nil, errTLSRefused{"closed the connection"}
	}
	return readTLSAnswer(c)
}

// tlsMaxFlight bounds what a server can make the probe keep.
const tlsMaxFlight = 256 << 10

func readTLSAnswer(r io.Reader) (*tlsAnswer, error) {
	var a *tlsAnswer
	var hs []byte // handshake messages, put together from their records
	total := 0
	for {
		var hd [5]byte
		if _, err := io.ReadFull(r, hd[:]); err != nil {
			if a != nil {
				return a, nil // the choice was made: enough
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, err
			}
			return nil, errTLSRefused{"closed the connection"}
		}
		n := int(binary.BigEndian.Uint16(hd[3:]))
		if hd[0] < 20 || hd[0] > 23 || hd[1] != 3 || n > 1<<14+2048 {
			if a != nil {
				return a, nil
			}
			return nil, errNotTLS
		}
		if total += n; total > tlsMaxFlight {
			return a, errors.New("too long an answer")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(r, body); err != nil {
			if a != nil {
				return a, nil
			}
			return nil, errTLSRefused{"closed the connection"}
		}
		switch hd[0] {
		case 21:
			if a != nil {
				return a, nil
			}
			if len(body) >= 2 {
				if body[0] == 1 && body[1] != 0 {
					continue // a warning (an unknown name, say): it goes on
				}
				return nil, errTLSRefused{"refused: " + tlsAlertWord(body[1])}
			}
			return nil, errTLSRefused{"refused"}
		case 22:
			hs = append(hs, body...)
		default:
			if a != nil {
				return a, nil // TLS 1.3 goes on encrypted
			}
			return nil, errNotTLS
		}
		for len(hs) >= 4 {
			l := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if l > tlsMaxFlight {
				return a, errors.New("too long an answer")
			}
			if len(hs) < 4+l {
				break
			}
			typ, m := hs[0], hs[4:4+l]
			hs = hs[4+l:]
			switch typ {
			case 2:
				if a = parseServerHello(m); a == nil {
					return nil, errNotTLS
				}
				if a.Version >= verTLS13 {
					return a, nil
				}
			case 11:
				if a != nil {
					a.Certs = parseCertMessage(m)
				}
			case 12:
				if a != nil {
					if n := tlsCipherName(a.Cipher); (strings.Contains(n, "_DHE_") || strings.Contains(n, "_DH_anon_")) && len(m) >= 2 {
						if pl := int(m[0])<<8 | int(m[1]); pl <= len(m)-2 {
							a.DHBits = bitLen(m[2 : 2+pl])
						}
					}
				}
			case 14:
				return a, nil
			}
		}
	}
}

func bitLen(b []byte) int {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return 0
	}
	n := len(b) * 8
	for x := b[0]; x&0x80 == 0; x <<= 1 {
		n--
	}
	return n
}

func parseServerHello(m []byte) *tlsAnswer {
	if len(m) < 35 || len(m) < 35+int(m[34])+3 {
		return nil
	}
	a := &tlsAnswer{Version: binary.BigEndian.Uint16(m)}
	p := m[35+int(m[34]):]
	a.Cipher = binary.BigEndian.Uint16(p)
	if p = p[3:]; len(p) >= 2 {
		p = p[2:]
		for len(p) >= 4 {
			id, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
			if len(p) < 4+l {
				break
			}
			if id == 43 && l == 2 {
				a.Version = binary.BigEndian.Uint16(p[4:])
			}
			p = p[4+l:]
		}
	}
	return a
}

func parseCertMessage(m []byte) [][]byte {
	if len(m) < 3 {
		return nil
	}
	var out [][]byte
	for m = m[3:]; len(m) >= 3; {
		l := int(m[0])<<16 | int(m[1])<<8 | int(m[2])
		if len(m) < 3+l {
			break
		}
		out = append(out, m[3:3+l])
		m = m[3+l:]
	}
	return out
}

func tlsAlertWord(a byte) string {
	switch a {
	case 0:
		return "closed"
	case 10:
		return "unexpected message"
	case 40:
		return "nothing in common (handshake failure)"
	case 47:
		return "illegal parameter"
	case 50:
		return "decode error"
	case 70:
		return "version not supported"
	case 71:
		return "insufficient security"
	case 80:
		return "internal error"
	case 86:
		return "inappropriate fallback"
	case 112:
		return "unknown name"
	}
	return fmt.Sprintf("alert %d", a)
}

func cipherIDs(lists ...[]tlsCipher) []uint16 {
	var out []uint16
	for _, l := range lists {
		for _, c := range l {
			out = append(out, c.id)
		}
	}
	return out
}

// tlsBest asks for the server's own best: everything offered at once,
// then, for servers too old to read that, less and less.
func tlsBest(ctx context.Context, dial func(context.Context) (net.Conn, error), name string, timeout time.Duration) (*tlsAnswer, error) {
	old := cipherIDs(tlsCiphers)
	var first error
	for _, h := range []tlsHello{
		{max: verTLS13, min: verTLS10, ciphers: cipherIDs(tls13Ciphers, tlsCiphers), name: name},
		{max: verTLS12, ciphers: old, name: name},
		{max: verTLS10, ciphers: old, bare: true},
		{max: verSSL30, ciphers: old, bare: true},
	} {
		a, err := tlsAskAgain(ctx, dial, h, timeout)
		if err == nil {
			return a, nil
		}
		if first == nil {
			first = err
		}
		var refused errTLSRefused
		if !errors.As(err, &refused) {
			return nil, err // no connection, no answer, or not TLS: asking less will not help
		}
	}
	return nil, first
}

// TLSOffer is one version the server accepts, and its ciphers with it.
type TLSOffer struct {
	Version string          `json:"version"`
	Ciphers []TLSCipherInfo `json:"ciphers"`
	Partial string          `json:"partial,omitempty"` // why the list may not be whole
	ver     uint16
}

// TLSCipherInfo is one cipher the server accepts.
type TLSCipherInfo struct {
	Name   string `json:"name"`
	DHBits int    `json:"dh_bits,omitempty"`
	Status string `json:"status"`
	Why    string `json:"why,omitempty"`
}

// tlsEnumerate finds every version and cipher the server accepts: it
// offers all, the server picks one, and that one is left out of the next
// offer, until it refuses.  One connection at a time: old devices have
// few to spare.
func tlsEnumerate(ctx context.Context, dial func(context.Context) (net.Conn, error), name string, timeout time.Duration, progress func(string)) []TLSOffer {
	var out []TLSOffer
	end := time.Now().Add(tlsEnumerateMax)
	for _, v := range []uint16{verTLS13, verTLS12, verTLS11, verTLS10, verSSL30} {
		left := cipherIDs(tlsCiphers)
		if v == verTLS13 {
			left = cipherIDs(tls13Ciphers)
		}
		of := TLSOffer{Version: TLSVersionWord(v), ver: v}
		for len(left) > 0 && ctx.Err() == nil {
			if time.Now().After(end) {
				of.Partial = fmt.Sprintf("out of time: it answers slowly, or limits connections; dpt stops after %s", tlsEnumerateMax)
				break
			}
			progress(fmt.Sprintf("%s, %d ciphers found", TLSVersionWord(v), len(of.Ciphers)))
			h := tlsHello{max: v, min: v, ciphers: left, name: name}
			a, err := tlsAskAgain(ctx, dial, h, timeout)
			var refused errTLSRefused
			if errors.As(err, &refused) && v < verTLS12 && len(of.Ciphers) == 0 {
				h.bare = true
				a, err = tlsAskAgain(ctx, dial, h, timeout)
			}
			if err != nil {
				if !errors.As(err, &refused) {
					of.Partial = smtpErr(err, timeout) // silence is not a no
				}
				break
			}
			if a.Version != v {
				break // it answers with another version: not this one
			}
			i := 0
			for i < len(left) && left[i] != a.Cipher {
				i++
			}
			if i == len(left) {
				break // it picked what was not offered
			}
			left = append(left[:i:i], left[i+1:]...)
			n := tlsCipherName(a.Cipher)
			c := TLSCipherInfo{Name: n, DHBits: a.DHBits}
			c.Status, c.Why = tlsCipherGrade(n)
			if a.DHBits > 0 && a.DHBits < 2048 && c.Status != DPTFail {
				c.Status, c.Why = DPTWarn, fmt.Sprintf("DH group of %d bits: too short", a.DHBits)
				if a.DHBits < 1024 {
					c.Status = DPTFail
				}
			}
			of.Ciphers = append(of.Ciphers, c)
		}
		if len(of.Ciphers) > 0 || of.Partial != "" {
			out = append(out, of)
		}
	}
	return out
}

// tlsEnumerateMax is how long the search for ciphers may take.
const tlsEnumerateMax = 90 * time.Second

// tlsRetryWait is the pause before asking again (a test shortens it).
var tlsRetryWait = time.Second

// tlsAskAgain is tlsAsk, asking twice more when no answer comes: a lost
// packet, or a server that limits connections, is not a refusal.
func tlsAskAgain(ctx context.Context, dial func(context.Context) (net.Conn, error), h tlsHello, timeout time.Duration) (*tlsAnswer, error) {
	for try := 1; ; try++ {
		a, err := tlsAsk(ctx, dial, h, timeout)
		var refused errTLSRefused
		if err == nil || errors.As(err, &refused) || errors.Is(err, errNotTLS) || try == 3 {
			return a, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(try) * tlsRetryWait):
		}
	}
}

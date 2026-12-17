// SPDX-License-Identifier: MIT

package dpt

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// Line is the certificate in one line.
func (c *CertInfo) Line() string {
	by := "by " + c.Issuer
	if c.SelfSigned {
		by = "self-signed"
	}
	key := c.Key
	if c.KeyBits > 0 {
		key += fmt.Sprintf(" %d", c.KeyBits)
	}
	return fmt.Sprintf("%s, %s, until %s, %s, %s", c.Subject, by, c.NotAfter.Format("2006-01-02"), c.SigAlg, key)
}

// RenderFeatures writes what an address offers, a line each, with what
// is wrong with each under it.
func RenderFeatures(w io.Writer, host string, a *DPTAddrReport, color bool) {
	o := newOut(w, color)
	f := a.Features
	line := func(name, v string) { fmt.Fprintf(w, "  %-18s %s\n", name, v) }
	yes := o.paint("1;32", "yes")
	yn := func(name string, on bool) {
		if on {
			line(name, yes)
		} else {
			line(name, "no")
		}
	}
	more := func(name, v string) { fmt.Fprintf(w, "    %-16s %s\n", name, v) }
	problems := func(ps []CertProblem) {
		for _, p := range ps {
			for i, l := range wrapWords(p.What, 78) {
				if i == 0 {
					more(p.Status, o.by(p.Status, l))
				} else {
					more("", o.by(p.Status, l))
				}
			}
		}
	}
	fmt.Fprintf(w, "FEATURES of %s\n", a.Address)
	yn("ICMP echo", f.ICMP)
	yn("DNS UDP/53", f.DNSUDP)
	yn("DNS TCP/53", f.DNSTCP)
	yn("recursion (RA)", f.Recursion)
	if f.EDNS0 {
		line("EDNS0", fmt.Sprintf("%s, UDP size %d", yes, f.EDNSSize))
	} else {
		line("EDNS0", "no")
	}
	yn("DNSSEC validation", f.DNSSEC)
	yn("DNS over TLS/853", f.DoT)
	if f.NTP {
		line("NTP", fmt.Sprintf("%s, stratum %d", yes, f.Stratum))
	} else {
		line("NTP", "no")
	}
	if h := f.HTTP; h != nil {
		s := fmt.Sprintf("%s, answers %d", yes, h.Code)
		if h.Redirect != "" {
			s += " to " + h.Redirect
		}
		if h.Server != "" {
			s += " (" + h.Server + ")"
		}
		line("HTTP TCP/80", s)
	} else {
		line("HTTP TCP/80", "no")
	}
	if h := f.HTTPS; h != nil {
		line("HTTPS TCP/443", fmt.Sprintf("%s, %s, %s", yes, h.Version, h.Cipher))
		if h.Cert != nil {
			more("certificate", h.Cert.Line())
		}
		problems(h.Problems)
	} else {
		line("HTTPS TCP/443", "no")
	}
	if s := f.SSH; s != nil {
		line("SSH TCP/22", yes+", "+s.Banner)
		if len(s.HostKeys) > 0 {
			more("host keys", strings.Join(s.HostKeys, ", "))
		}
		problems(s.Problems)
		if s.Client != "" {
			more("to get in", s.Client)
		}
	} else {
		line("SSH TCP/22", "no")
	}
	if f.Telnet {
		line("telnet TCP/23", yes)
		more(DPTFail, o.red("passwords go in the clear: turn it off and use SSH"))
	} else {
		line("telnet TCP/23", "no")
	}
	if r := f.RDP; r != nil {
		sec := "the old RDP encryption only"
		switch {
		case r.NLAOnly:
			sec = "NLA required"
		case r.NLA:
			sec = "NLA offered"
		case r.TLS:
			sec = "TLS, no NLA"
		}
		line("RDP TCP/3389", yes+", "+sec)
		if r.HTTPS != nil && r.HTTPS.Cert != nil {
			more("certificate", r.HTTPS.Cert.Line())
		}
		problems(r.Problems)
	} else {
		line("RDP TCP/3389", "no")
	}
	if v := f.VNC; v != nil {
		s := yes + ", RFB " + v.Version
		if len(v.Types) > 0 {
			s += ", " + strings.Join(v.Types, ", ")
		}
		line("VNC TCP/5900", s)
		if v.Refused != "" {
			more("refused", v.Refused)
		}
		problems(v.Problems)
	} else {
		line("VNC TCP/5900", "no")
	}
	yn("whois TCP/43", f.Whois)
	yn("RDAP HTTPS/443", f.RDAP)
	yn("LDAP TCP/389", f.LDAP)
	yn("LDAPS TCP/636", f.LDAPS)
	if f.HTTPS != nil && len(f.HTTPS.Problems) > 0 {
		fmt.Fprintf(w, "\ncertificate %s says how to put HTTPS right, and which browser opens it\n", host)
	}
	if f.RDP != nil && f.RDP.HTTPS != nil && len(f.RDP.Problems) > 0 {
		fmt.Fprintf(w, "\ncertificate %s:3389 looks closer at RDP's certificate\n", host)
	}
}

// RenderCert writes a certificate run.
func RenderCert(w io.Writer, r *CertReport, color bool) {
	o := newOut(w, color)
	s := o.bold(r.Target.Input)
	if ip := r.Target.Tested[0]; ip != r.Target.Input {
		s += "  (" + ip + ")"
	}
	o.line("TARGET", fmt.Sprintf("%s   port %d", s, r.Port))
	if r.Error != "" {
		o.line("TLS", o.red(r.Error))
		return
	}
	for i, c := range r.Chain {
		sec := "CERT"
		if i > 0 {
			sec = "ISSUER"
		}
		o.line(sec, o.bold(c.Subject))
		if len(c.Names) > 0 {
			for _, l := range wrapWords("for "+strings.Join(c.Names, ", "), 68) {
				o.line("", l)
			}
		}
		if c.SelfSigned {
			o.line("", "self-signed")
		} else {
			o.line("", "signed by "+c.Issuer)
		}
		o.line("", fmt.Sprintf("from %s to %s, %s", c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"), CertExpiryWords(c.NotAfter)))
		key := c.Key
		if c.KeyBits > 0 {
			key += fmt.Sprintf(" %d bits", c.KeyBits)
		}
		o.line("", fmt.Sprintf("signature %s   key %s", c.SigAlg, key))
		if i == 0 {
			o.line("", "SHA-256 fingerprint")
			o.line("", "  "+c.SHA256[:min(48, len(c.SHA256))])
			o.line("", "  "+c.SHA256[min(48, len(c.SHA256)):])
		}
	}
	for i, of := range r.Offers {
		sec := ""
		if i == 0 {
			sec = "TLS"
		}
		v := of.Version
		if of.ver < verTLS12 {
			v = o.yellow(v)
		}
		o.line(sec, v)
		for _, c := range of.Ciphers {
			l := "  " + fmt.Sprintf("%-48s", c.Name)
			if c.Status == DPTOK {
				l += o.paint("32", "good")
			} else {
				l += o.by(c.Status, c.Why)
			}
			o.line("", l)
		}
		if of.Partial != "" {
			o.line("", "  "+o.yellow("not all known: "+of.Partial))
		}
	}
	// the worst first; a fix given once is not given again
	probs := append(append([]CertProblem{}, r.Problems...), r.TLSFixes...)
	slices.SortStableFunc(probs, func(a, b CertProblem) int { return dptRank(b.Status) - dptRank(a.Status) })
	said := map[string]bool{}
	for i, p := range probs {
		sec := ""
		if i == 0 {
			sec = "PROBLEMS"
		}
		for j, l := range wrapWords(p.What, 63) {
			h := "     "
			if j == 0 {
				h = o.status(p.Status) + " "
			}
			o.line(sec, h+o.by(p.Status, l))
			sec = ""
		}
		if said[p.Fix] {
			p.Fix = "the same as above"
		}
		said[p.Fix] = true
		for j, l := range wrapWords(p.Fix, 58) {
			h := "          "
			if j == 0 {
				h = "     fix: "
			}
			o.line("", h+l)
		}
	}
	if len(probs) == 0 {
		o.line("PROBLEMS", "none")
	}
	for i, b := range r.Browsers {
		sec := ""
		if i == 0 {
			sec = "BROWSERS"
		}
		for j, l := range wrapWords(b.Note, 55) {
			h := strings.Repeat(" ", 15)
			if j == 0 {
				h = fmt.Sprintf("%-15s", b.Browser)
			}
			o.line(sec, h+o.by(b.Status, l))
			sec = ""
		}
	}
	if len(r.Browsers) > 0 {
		o.line("", o.dim("as of "+CertBrowsersChecked+"; browsers change"))
	}
	o.summary([][2][]string{{{"CERTIFICATE", "TLS"}, {worst(r.Problems), worst(r.TLSFixes)}}})
}

func worst(ps []CertProblem) string {
	s := DPTOK
	for _, p := range ps {
		if dptRank(p.Status) > dptRank(s) {
			s = p.Status
		}
	}
	return s
}

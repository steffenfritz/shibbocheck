package checks

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
)

const (
	refDFNServerCerts = "https://doku.tid.dfn.de/de:certificates"
	refRFC7465        = "https://www.rfc-editor.org/rfc/rfc7465"
	refSweet32        = "https://sweet32.info"
)

// RemoteTLS checks the server certificate chain, protocol versions and cipher suites (REMOTE-TLS-*).
var RemoteTLS = Check{ID: "REMOTE-TLS", Run: runRemoteTLS}

// suiteGroup returns the TLS 1.2 suite IDs whose names match keep.
func suiteGroup(keep func(name string) bool) []uint16 {
	var ids []uint16
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if keep(c.Name) && slices.Contains(c.SupportedVersions, tls.VersionTLS12) {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

func allSuites() []uint16 { return suiteGroup(func(string) bool { return true }) }

func runRemoteTLS(t Target) ([]finding.Finding, error) {
	remoteSkipVerify = false
	target := remoteHostPort(t.URL)
	var out []finding.Finding
	add := func(id string, sev finding.Severity, title, detail, ref string) {
		out = append(out, remoteFinding(id, sev, target, title, detail, ref))
	}

	st, err := remoteHandshake(t.URL, &tls.Config{MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, fmt.Errorf("TLS connection to %s: %w", target, err)
	}
	out = append(out, chainRules(t.URL.Hostname(), target, st.PeerCertificates)...)

	accepts := func(cfg *tls.Config) (tls.ConnectionState, bool) {
		st, err := remoteHandshake(t.URL, cfg)
		return st, err == nil
	}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if _, ok := accepts(&tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: allSuites()}); ok {
			add("REMOTE-TLS-005", finding.High, tls.VersionName(v)+" accepted",
				"TLS 1.0 and 1.1 are deprecated (RFC 8996) and forbidden by BSI TR-03116-4; disable them", refBSI)
		}
	}
	if _, ok := accepts(&tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13}); !ok {
		add("REMOTE-TLS-006", finding.Info, "TLS 1.3 not offered", "BSI TR-03116-4 recommends offering TLS 1.3", refBSI)
	}
	tls12 := func(ids []uint16) (tls.ConnectionState, bool) {
		return accepts(&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: ids})
	}
	if _, ok := tls12([]uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}); !ok {
		add("REMOTE-TLS-007", finding.Low, "Required TLS 1.2 suite not offered",
			"BSI TR-03116-4 requires TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 or TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 for TLS 1.2", refBSI)
	}
	weak := func(name string) bool { return strings.Contains(name, "RC4") || strings.Contains(name, "3DES") }
	for _, g := range []struct {
		id   string
		sev  finding.Severity
		what string
		keep func(string) bool
		why  string
		ref  string
	}{
		{"REMOTE-TLS-008", finding.Info, "Static RSA key exchange accepted", func(n string) bool { return strings.HasPrefix(n, "TLS_RSA_") && !weak(n) },
			"no forward secrecy; BSI TR-03116-4 requires ECDHE (hardening hint)", refBSI},
		{"REMOTE-TLS-009", finding.Info, "AES-CBC suite accepted", func(n string) bool { return strings.Contains(n, "_CBC_") && !weak(n) },
			"BSI TR-03116-4 prefers GCM suites (hardening hint)", refBSI},
		{"REMOTE-TLS-010", finding.High, "RC4 suite accepted", func(n string) bool { return strings.Contains(n, "RC4") },
			"RC4 is broken and prohibited by RFC 7465; disable it", refRFC7465},
		{"REMOTE-TLS-011", finding.Medium, "3DES suite accepted", func(n string) bool { return strings.Contains(n, "3DES") },
			"3DES has a 64-bit block size and is vulnerable to Sweet32; disable it", refSweet32},
	} {
		if st, ok := tls12(suiteGroup(g.keep)); ok {
			add(g.id, g.sev, g.what+": "+tls.CipherSuiteName(st.CipherSuite), g.why, g.ref)
		}
	}
	add("REMOTE-TLS-012", finding.Info, "Some TLS features not tested",
		"Go's TLS client cannot offer SSLv3, DHE suites, individual TLS 1.3 suites, CCM or CBC-SHA384 suites; check them with another tool (e.g. testssl.sh)", refBSI)
	return out, nil
}

// chainRules validates the presented chain (REMOTE-TLS-001..004) and sets remoteSkipVerify on failure.
func chainRules(host, target string, certs []*x509.Certificate) []finding.Finding {
	if len(certs) == 0 {
		remoteSkipVerify = true
		return []finding.Finding{remoteFinding("REMOTE-TLS-001", finding.High, target, "No server certificate", "the server presented no certificate", refDFNServerCerts)}
	}
	leaf := certs[0]
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, Roots: remoteRoots, CurrentTime: now()})
	if err != nil {
		remoteSkipVerify = true
		id, title := "REMOTE-TLS-001", "Server certificate invalid: "+err.Error()
		var inv x509.CertificateInvalidError
		var hn x509.HostnameError
		var ua x509.UnknownAuthorityError
		switch {
		case errors.As(err, &inv) && inv.Reason == x509.Expired:
			title = "Server certificate expired"
			for _, c := range certs {
				if now().After(c.NotAfter) {
					title += " (" + c.Subject.CommonName + " on " + c.NotAfter.UTC().Format("2006-01-02") + ")"
					break
				}
			}
		case errors.As(err, &hn):
			title = "Server certificate does not match host name " + host
		case errors.As(err, &ua):
			last := certs[len(certs)-1]
			if !bytes.Equal(last.RawIssuer, last.RawSubject) {
				id, title = "REMOTE-TLS-003", "Server certificate chain incomplete: intermediate probably missing"
			} else {
				title = "Server certificate not trusted (self-signed or unknown CA)"
			}
		}
		return []finding.Finding{remoteFinding(id, finding.High, target, title,
			"browsers and SPs reject this certificate; DFN expects the server certificate plus its intermediate certificates", refDFNServerCerts)}
	}

	var out []finding.Finding
	if left := leaf.NotAfter.Sub(now()); left < 30*day {
		out = append(out, remoteFinding("REMOTE-TLS-002", finding.Medium, target, "Server certificate expires in less than 30 days",
			"expires on "+leaf.NotAfter.UTC().Format("2006-01-02"), refDFNServerCerts))
	}
	var extra []string
	for _, c := range certs[1:] {
		inChain := false
		for _, cc := range chains[0][:len(chains[0])-1] { // root of the verified chain excluded
			if bytes.Equal(cc.Raw, c.Raw) {
				inChain = true
			}
		}
		if !inChain || bytes.Equal(c.RawIssuer, c.RawSubject) {
			extra = append(extra, c.Subject.String())
		}
	}
	if len(extra) > 0 {
		out = append(out, remoteFinding("REMOTE-TLS-004", finding.Low, target, "Extra certificates in the server chain",
			"sent but not needed: "+strings.Join(extra, "; ")+"; DFN expects only the server certificate and its intermediates", refDFNServerCerts))
	}
	return out
}

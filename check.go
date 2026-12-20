package tlsaudit

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultTimeout is the default connect and handshake timeout.
const DefaultTimeout = 3 * time.Second

// Options controls a scan.
type Options struct {
	// Timeout limits each connect and handshake. Zero uses DefaultTimeout.
	Timeout time.Duration
	// SNI is the server name sent in SNI and checked against the certificate.
	// Empty uses the host part of the target.
	SNI string
	// CheckHSTS makes one HTTPS request and checks Strict-Transport-Security.
	CheckHSTS bool
	// Now is the reference time for expiry checks. Zero uses time.Now().
	Now time.Time
	// RootCAs overrides the system root pool for chain verification.
	RootCAs *x509.CertPool
}

// Check audits the TLS endpoint at target ("host:port").
func Check(target string, opts Options) (*Report, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("target must be host:port: %w", err)
	}
	if host == "" {
		return nil, errors.New("target host is empty")
	}
	if host == " " {
		return nil, errors.New("target host is empty")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return nil, fmt.Errorf("invalid port %q", port)
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	serverName := opts.SNI
	if serverName == "" {
		serverName = host
	}

	rep := &Report{
		Target:       target,
		SNI:          serverName,
		ScannedAt:    now.UTC().Format(time.RFC3339),
		Certificates: []CertInfo{},
		WeakCiphers:  []string{},
		Findings:     []Finding{},
	}

	mainCfg := baseConfig(serverName, tls.VersionTLS10, 0, nil)
	mainCfg.NextProtos = []string{"h2", "http/1.1"}
	state, err := handshakeState(target, mainCfg, timeout)
	if err != nil {
		return nil, fmt.Errorf("TLS handshake with %s failed: %w", target, err)
	}
	rep.Connection = ConnectionInfo{
		Version:     tls.VersionName(state.Version),
		CipherSuite: tls.CipherSuiteName(state.CipherSuite),
		ALPN:        state.NegotiatedProtocol,
		ServerName:  serverName,
	}
	rep.Certificates = describeCertificates(state.PeerCertificates, opts.RootCAs, now)
	rep.HostnameMismatch = hostnameMismatch(state.PeerCertificates, serverName)
	rep.Versions = probeVersions(target, serverName, timeout)
	rep.WeakCiphers = probeWeakCiphers(target, serverName, timeout)
	if opts.CheckHSTS {
		rep.HSTS = checkHSTS(target, serverName, timeout)
	}
	Evaluate(rep)
	return rep, nil
}

func baseConfig(serverName string, minVersion, maxVersion uint16, suites []uint16) *tls.Config {
	cfg := &tls.Config{
		InsecureSkipVerify: true, // certificates are inspected and verified by hand
		ServerName:         serverName,
		MinVersion:         minVersion,
		MaxVersion:         maxVersion,
	}
	if len(suites) > 0 {
		cfg.CipherSuites = suites
	}
	return cfg
}

func handshakeState(addr string, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, error) {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

func probeVersions(addr, serverName string, timeout time.Duration) VersionSupport {
	try := func(version uint16) bool {
		state, err := handshakeState(addr, baseConfig(serverName, version, version, nil), timeout)
		return err == nil && state.Version == version
	}
	return VersionSupport{
		TLS10: try(tls.VersionTLS10),
		TLS11: try(tls.VersionTLS11),
		TLS12: try(tls.VersionTLS12),
		TLS13: try(tls.VersionTLS13),
	}
}

// WeakCipherCandidates returns the weak cipher suite IDs this build can offer
// in a TLS 1.0-1.2 handshake, taken from the standard library suite lists.
func WeakCipherCandidates() []uint16 {
	seen := map[uint16]bool{}
	var ids []uint16
	add := func(list []*tls.CipherSuite) {
		for _, cs := range list {
			if seen[cs.ID] || !IsWeakCipherName(cs.Name) {
				continue
			}
			seen[cs.ID] = true
			ids = append(ids, cs.ID)
		}
	}
	add(tls.CipherSuites())
	add(tls.InsecureCipherSuites())
	return ids
}

func probeWeakCiphers(addr, serverName string, timeout time.Duration) []string {
	found := []string{}
	for _, id := range WeakCipherCandidates() {
		cfg := baseConfig(serverName, tls.VersionTLS10, tls.VersionTLS12, []uint16{id})
		state, err := handshakeState(addr, cfg, timeout)
		if err == nil && state.CipherSuite == id {
			found = append(found, tls.CipherSuiteName(id))
		}
	}
	sort.Strings(found)
	return found
}

func describeCertificates(certs []*x509.Certificate, roots *x509.CertPool, now time.Time) []CertInfo {
	out := make([]CertInfo, 0, len(certs))
	if len(certs) == 0 {
		return out
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	verifyOpts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
	}
	_, verifyErr := certs[0].Verify(verifyOpts)
	if verifyErr != nil {
		// An expired or not-yet-valid leaf is reported by the expiry rules.
		// Re-check chain trust at the middle of the leaf validity window so
		// an expired certificate from a trusted CA is not called unknown.
		leaf := certs[0]
		if mid := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2); mid.After(leaf.NotBefore) {
			retry := verifyOpts
			retry.CurrentTime = mid
			if _, err := leaf.Verify(retry); err == nil {
				verifyErr = nil
			}
		}
	}
	leafSelf := isSelfSigned(certs[0])
	for i, c := range certs {
		keyType, keyBits := keyInfo(c.PublicKey)
		names := append([]string{}, c.DNSNames...)
		if len(names) == 0 {
			names = []string{}
		}
		info := CertInfo{
			Subject:            c.Subject.String(),
			Issuer:             c.Issuer.String(),
			DNSNames:           names,
			NotBefore:          c.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:           c.NotAfter.UTC().Format(time.RFC3339),
			DaysToExpiry:       int(math.Floor(c.NotAfter.Sub(now).Hours() / 24)),
			LifetimeDays:       int(math.Round(c.NotAfter.Sub(c.NotBefore).Hours() / 24)),
			KeyType:            keyType,
			KeyBits:            keyBits,
			SignatureAlgorithm: c.SignatureAlgorithm.String(),
		}
		if i == 0 {
			info.SelfSigned = leafSelf
			if verifyErr != nil && !leafSelf {
				info.UnknownAuthority = true
				info.TrustError = verifyErr.Error()
			}
		}
		out = append(out, info)
	}
	return out
}

func isSelfSigned(c *x509.Certificate) bool {
	if !bytes.Equal(c.RawIssuer, c.RawSubject) {
		return false
	}
	return c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func keyInfo(pub crypto.PublicKey) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return "unknown", 0
	}
}

func hostnameMismatch(certs []*x509.Certificate, name string) bool {
	if len(certs) == 0 {
		return false
	}
	return certs[0].VerifyHostname(name) != nil
}

var maxAgePattern = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d+)"?`)

// parseHSTSMaxAge extracts max-age seconds from an HSTS header value.
func parseHSTSMaxAge(header string) int {
	m := maxAgePattern.FindStringSubmatch(header)
	if len(m) != 2 {
		return 0
	}
	v, err := strconv.Atoi(m[1])
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func checkHSTS(target, serverName string, timeout time.Duration) HSTSInfo {
	info := HSTSInfo{Checked: true}
	transport := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: serverName},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get("https://" + target + "/")
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	header := strings.TrimSpace(resp.Header.Get("Strict-Transport-Security"))
	if header == "" {
		return info
	}
	info.Present = true
	info.Header = header
	info.MaxAge = parseHSTSMaxAge(header)
	return info
}

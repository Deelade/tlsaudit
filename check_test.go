package tlsaudit

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func testNow() time.Time { return time.Now().UTC().Truncate(time.Second) }

func TestCheckCleanServer(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{
		dnsNames:  []string{"localhost"},
		notBefore: now.Add(-30 * 24 * time.Hour),
		notAfter:  now.Add(90 * 24 * time.Hour),
	})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("findings = %v, want none", findingIDs(rep.Findings))
	}
	if rep.Score != 100 || rep.Grade != "A" {
		t.Errorf("score/grade = %d/%s, want 100/A", rep.Score, rep.Grade)
	}
	if rep.Target != addr || rep.SNI != "localhost" {
		t.Errorf("target/sni = %q/%q", rep.Target, rep.SNI)
	}
	if rep.ScannedAt != now.Format(time.RFC3339) {
		t.Errorf("scanned at = %q, want %q", rep.ScannedAt, now.Format(time.RFC3339))
	}
	if rep.Connection.Version != "TLS 1.3" {
		t.Errorf("negotiated version = %q, want TLS 1.3", rep.Connection.Version)
	}
	if rep.Connection.CipherSuite == "" || rep.Connection.ServerName != "localhost" {
		t.Errorf("connection = %+v", rep.Connection)
	}
	if rep.Versions != (VersionSupport{TLS12: true, TLS13: true}) {
		t.Errorf("versions = %+v, want 1.2 and 1.3 only", rep.Versions)
	}
	if len(rep.WeakCiphers) != 0 {
		t.Errorf("weak ciphers = %v, want none", rep.WeakCiphers)
	}
	if rep.HostnameMismatch {
		t.Error("hostname mismatch reported for matching certificate")
	}
	if rep.HSTS.Checked {
		t.Error("HSTS should not be checked without CheckHSTS")
	}
	if len(rep.Certificates) != 1 {
		t.Fatalf("certificates = %d, want 1", len(rep.Certificates))
	}
	c := rep.Certificates[0]
	if c.Subject != "CN=localhost" || c.Issuer != "CN=tlsaudit test CA" {
		t.Errorf("subject/issuer = %q / %q", c.Subject, c.Issuer)
	}
	if c.KeyType != "ECDSA" || c.KeyBits != 256 || c.SignatureAlgorithm != "ECDSA-SHA256" {
		t.Errorf("key = %s %d %s", c.KeyType, c.KeyBits, c.SignatureAlgorithm)
	}
	if c.DaysToExpiry != 90 || c.LifetimeDays != 120 {
		t.Errorf("days to expiry / lifetime = %d / %d, want 90 / 120", c.DaysToExpiry, c.LifetimeDays)
	}
	if c.SelfSigned || c.UnknownAuthority {
		t.Errorf("clean cert flagged: self-signed=%v unknown=%v", c.SelfSigned, c.UnknownAuthority)
	}
	if len(c.DNSNames) != 1 || c.DNSNames[0] != "localhost" {
		t.Errorf("dns names = %v", c.DNSNames)
	}
	if c.NotBefore != now.Add(-30*24*time.Hour).Format(time.RFC3339) {
		t.Errorf("not before = %q", c.NotBefore)
	}
	if c.NotAfter != now.Add(90*24*time.Hour).Format(time.RFC3339) {
		t.Errorf("not after = %q", c.NotAfter)
	}
}

func TestCheckTLS10Enabled(t *testing.T) {
	now := testNow()
	cert := newLeaf(t, newTestCA(t), certSpec{selfSigned: true, dnsNames: []string{"localhost"}})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10})

	rep, err := Check(addr, Options{SNI: "localhost", Now: now, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !rep.Versions.TLS10 || rep.Versions.TLS11 || rep.Versions.TLS12 || rep.Versions.TLS13 {
		t.Errorf("versions = %+v, want TLS 1.0 only", rep.Versions)
	}
	if rep.Connection.Version != "TLS 1.0" {
		t.Errorf("negotiated = %q, want TLS 1.0", rep.Connection.Version)
	}
	requireFinding(t, rep, "TLS-001")
	rejectFinding(t, rep, "TLS-002")
	requireFinding(t, rep, "TLS-012")
}

func TestCheckTLS11Enabled(t *testing.T) {
	now := testNow()
	cert := newLeaf(t, newTestCA(t), certSpec{selfSigned: true, dnsNames: []string{"localhost"}})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS11, MaxVersion: tls.VersionTLS11})

	rep, err := Check(addr, Options{SNI: "localhost", Now: now, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.Versions.TLS10 || !rep.Versions.TLS11 || rep.Versions.TLS12 || rep.Versions.TLS13 {
		t.Errorf("versions = %+v, want TLS 1.1 only", rep.Versions)
	}
	requireFinding(t, rep, "TLS-002")
	rejectFinding(t, rep, "TLS-001")
	requireFinding(t, rep, "TLS-012")
}

func TestCheckTLS12Only(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{notBefore: now.Add(-time.Hour), notAfter: now.Add(90 * 24 * time.Hour)})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.Versions != (VersionSupport{TLS12: true}) {
		t.Errorf("versions = %+v, want TLS 1.2 only", rep.Versions)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-012" {
		t.Fatalf("findings = %v, want [TLS-012]", got)
	}
	if rep.Findings[0].Severity != SeverityLow {
		t.Errorf("TLS-012 severity = %s, want low", rep.Findings[0].Severity)
	}
	if rep.Score != 97 || rep.Grade != "A" {
		t.Errorf("score/grade = %d/%s, want 97/A", rep.Score, rep.Grade)
	}
}

func TestCheckExpiredCertificate(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-24 * time.Hour)})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.Certificates[0].DaysToExpiry != -1 {
		t.Errorf("days to expiry = %d, want -1", rep.Certificates[0].DaysToExpiry)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-003" {
		t.Fatalf("findings = %v, want [TLS-003]", got)
	}
	f := rep.Findings[0]
	if f.Severity != SeverityCritical || !strings.Contains(f.Detail, "1 days ago") {
		t.Errorf("finding = %+v", f)
	}
	if rep.Score != 65 || rep.Grade != "D" {
		t.Errorf("score/grade = %d/%s, want 65/D", rep.Score, rep.Grade)
	}
}

func TestCheckExpiresIn10Days(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{notBefore: now.Add(-30 * 24 * time.Hour), notAfter: now.Add(10 * 24 * time.Hour)})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.Certificates[0].DaysToExpiry != 10 {
		t.Errorf("days to expiry = %d, want 10", rep.Certificates[0].DaysToExpiry)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-004" {
		t.Fatalf("findings = %v, want [TLS-004]", got)
	}
	rejectFinding(t, rep, "TLS-003")
	rejectFinding(t, rep, "TLS-005")
	if rep.Score != 80 || rep.Grade != "C" {
		t.Errorf("score/grade = %d/%s, want 80/C", rep.Score, rep.Grade)
	}
}

func TestCheckExpiresIn25Days(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{notBefore: now.Add(-30 * 24 * time.Hour), notAfter: now.Add(25 * 24 * time.Hour)})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-005" {
		t.Fatalf("findings = %v, want [TLS-005]", got)
	}
	if rep.Score != 90 || rep.Grade != "B" {
		t.Errorf("score/grade = %d/%s, want 90/B", rep.Score, rep.Grade)
	}
}

func TestCheckHostnameMismatch(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{dnsNames: []string{"other.example"}})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !rep.HostnameMismatch {
		t.Error("hostname mismatch not reported")
	}
	f := requireFinding(t, rep, "TLS-006")
	if !strings.Contains(f.Detail, "localhost") {
		t.Errorf("detail = %q, want host name", f.Detail)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 {
		t.Errorf("findings = %v, want only TLS-006", got)
	}
}

func TestCheckSelfSignedCertificate(t *testing.T) {
	now := testNow()
	cert := newLeaf(t, newTestCA(t), certSpec{selfSigned: true, dnsNames: []string{"localhost"}})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	c := rep.Certificates[0]
	if !c.SelfSigned || c.UnknownAuthority {
		t.Errorf("self-signed=%v unknown-authority=%v, want true/false", c.SelfSigned, c.UnknownAuthority)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-007" {
		t.Fatalf("findings = %v, want [TLS-007]", got)
	}
	if rep.Score != 80 || rep.Grade != "C" {
		t.Errorf("score/grade = %d/%s, want 80/C", rep.Score, rep.Grade)
	}
}

func TestCheckUnknownAuthority(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: x509.NewCertPool(), Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	c := rep.Certificates[0]
	if c.SelfSigned || !c.UnknownAuthority || c.TrustError == "" {
		t.Errorf("self-signed=%v unknown=%v trust-error=%q", c.SelfSigned, c.UnknownAuthority, c.TrustError)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-008" {
		t.Fatalf("findings = %v, want [TLS-008]", got)
	}
	if rep.Score != 90 || rep.Grade != "B" {
		t.Errorf("score/grade = %d/%s, want 90/B", rep.Score, rep.Grade)
	}
}

func TestCheckWeakRSASignature(t *testing.T) {
	now := testNow()
	cert := newLeaf(t, newTestCA(t), certSpec{keyKind: "rsa2048", signAlg: x509.SHA1WithRSA, selfSigned: true, dnsNames: []string{"localhost"}})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadRSA()})

	rep, err := Check(addr, Options{SNI: "localhost", Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	c := rep.Certificates[0]
	if c.SignatureAlgorithm != "SHA1-RSA" {
		t.Errorf("signature algorithm = %q, want SHA1-RSA", c.SignatureAlgorithm)
	}
	f := requireFinding(t, rep, "TLS-009")
	if !strings.Contains(f.Detail, "SHA1-RSA") {
		t.Errorf("detail = %q", f.Detail)
	}
}

func TestCheckWeakECDSASignature(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{signAlg: x509.ECDSAWithSHA1})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.Certificates[0].SignatureAlgorithm != "ECDSA-SHA1" {
		t.Errorf("signature algorithm = %q, want ECDSA-SHA1", rep.Certificates[0].SignatureAlgorithm)
	}
	requireFinding(t, rep, "TLS-009")
}

func TestCheckWeakRSA1024Key(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{keyKind: "rsa1024"})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadRSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	c := rep.Certificates[0]
	if c.KeyType != "RSA" || c.KeyBits != 1024 {
		t.Errorf("key = %s %d-bit, want RSA 1024-bit", c.KeyType, c.KeyBits)
	}
	f := requireFinding(t, rep, "TLS-010")
	if !strings.Contains(f.Detail, "RSA 1024-bit") {
		t.Errorf("detail = %q", f.Detail)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 {
		t.Errorf("findings = %v, want only TLS-010", got)
	}
}

func TestCheckWeakCipherOffered(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{})
	addr := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA},
	})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(rep.WeakCiphers) != 1 || rep.WeakCiphers[0] != "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" {
		t.Fatalf("weak ciphers = %v", rep.WeakCiphers)
	}
	f := requireFinding(t, rep, "TLS-011")
	if !strings.Contains(f.Detail, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA") {
		t.Errorf("detail = %q", f.Detail)
	}
	want := []string{"TLS-011", "TLS-012"}
	got := findingIDs(rep.Findings)
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("findings = %v, want %v", got, want)
	}
	if rep.Score != 77 || rep.Grade != "C" {
		t.Errorf("score/grade = %d/%s, want 77/C", rep.Score, rep.Grade)
	}
}

func TestCheckLongLifetime(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{notBefore: now.Add(-900 * 24 * time.Hour), notAfter: now.Add(900 * 24 * time.Hour)})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.Certificates[0].LifetimeDays != 1800 {
		t.Errorf("lifetime = %d days, want 1800", rep.Certificates[0].LifetimeDays)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-013" {
		t.Fatalf("findings = %v, want [TLS-013]", got)
	}
	if rep.Score != 97 || rep.Grade != "A" {
		t.Errorf("score/grade = %d/%s, want 97/A", rep.Score, rep.Grade)
	}
}

func TestCheckHSTSMissing(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{})
	addr := startHTTPSServer(t, cert, "")

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now, CheckHSTS: true})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !rep.HSTS.Checked || rep.HSTS.Present || rep.HSTS.Error != "" {
		t.Errorf("hsts = %+v, want checked, not present, no error", rep.HSTS)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-014" {
		t.Fatalf("findings = %v, want [TLS-014]", got)
	}
	if rep.Score != 90 || rep.Grade != "B" {
		t.Errorf("score/grade = %d/%s, want 90/B", rep.Score, rep.Grade)
	}
}

func TestCheckHSTSShort(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{})
	addr := startHTTPSServer(t, cert, "max-age=60")

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now, CheckHSTS: true})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !rep.HSTS.Checked || !rep.HSTS.Present || rep.HSTS.MaxAge != 60 || rep.HSTS.Header != "max-age=60" {
		t.Errorf("hsts = %+v", rep.HSTS)
	}
	if got := findingIDs(rep.Findings); len(got) != 1 || got[0] != "TLS-015" {
		t.Fatalf("findings = %v, want [TLS-015]", got)
	}
	if rep.Score != 97 || rep.Grade != "A" {
		t.Errorf("score/grade = %d/%s, want 97/A", rep.Score, rep.Grade)
	}
}

func TestCheckHSTSStrong(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{})
	addr := startHTTPSServer(t, cert, "max-age=31536000; includeSubDomains")

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now, CheckHSTS: true})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !rep.HSTS.Present || rep.HSTS.MaxAge != 31536000 {
		t.Errorf("hsts = %+v", rep.HSTS)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("findings = %v, want none", findingIDs(rep.Findings))
	}
	if rep.Score != 100 || rep.Grade != "A" {
		t.Errorf("score/grade = %d/%s, want 100/A", rep.Score, rep.Grade)
	}
}

func TestCheckHSTSSkippedWithoutFlag(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{})
	addr := startHTTPSServer(t, cert, "")

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.HSTS.Checked || rep.HSTS.Present {
		t.Errorf("hsts = %+v, want not checked", rep.HSTS)
	}
	rejectFinding(t, rep, "TLS-014")
	rejectFinding(t, rep, "TLS-015")
}

func TestCheckSendsSNI(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{})
	var mu sync.Mutex
	var seen []string
	cfg := &tls.Config{
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			seen = append(seen, hi.ServerName)
			mu.Unlock()
			return &cert, nil
		},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: aeadECDSA(),
	}
	addr := startTLSServer(t, cfg)

	rep, err := Check(addr, Options{SNI: "custom.example", RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	mu.Lock()
	got := append([]string{}, seen...)
	mu.Unlock()
	if len(got) == 0 {
		t.Fatal("server did not receive a ClientHello")
	}
	for _, name := range got {
		if name != "custom.example" {
			t.Fatalf("server saw SNI %q, want custom.example", name)
		}
	}
	if rep.SNI != "custom.example" || !rep.HostnameMismatch {
		t.Errorf("sni=%q hostname-mismatch=%v, want custom.example / true", rep.SNI, rep.HostnameMismatch)
	}
	requireFinding(t, rep, "TLS-006")
}

func TestCheckIPCertificateDefaultSNI(t *testing.T) {
	ca := newTestCA(t)
	now := testNow()
	cert := newLeaf(t, ca, certSpec{ips: []net.IP{net.ParseIP("127.0.0.1")}})
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()}
	addr := startTLSServer(t, cfg)

	rep, err := Check(addr, Options{RootCAs: ca.pool, Now: now})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	host, _, _ := net.SplitHostPort(addr)
	if rep.SNI != host {
		t.Errorf("sni = %q, want host %q", rep.SNI, host)
	}
	if rep.HostnameMismatch {
		t.Error("hostname mismatch for matching IP SAN")
	}
	rejectFinding(t, rep, "TLS-006")
	if rep.Connection.Version != "TLS 1.3" {
		t.Errorf("negotiated = %q", rep.Connection.Version)
	}
}

func TestCheckALPN(t *testing.T) {
	ca := newTestCA(t)
	cert := newLeaf(t, ca, certSpec{})
	addr := startTLSServer(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: aeadECDSA(),
		NextProtos:   []string{"h2", "http/1.1"},
	})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if rep.Connection.ALPN != "h2" {
		t.Errorf("alpn = %q, want h2", rep.Connection.ALPN)
	}
}

func TestCheckInvalidTargets(t *testing.T) {
	cases := []string{
		"",
		"localhost",
		"localhost:",
		":443",
		"localhost:0",
		"localhost:65536",
		"localhost:abc",
		"localhost:-1",
		"::1:443",
	}
	for _, target := range cases {
		if _, err := Check(target, Options{Timeout: 100 * time.Millisecond}); err == nil {
			t.Errorf("Check(%q) returned nil error, want error", target)
		}
	}
}

func TestCheckUnreachable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	if _, err := Check(addr, Options{Timeout: 500 * time.Millisecond}); err == nil {
		t.Fatal("Check on closed port returned nil error")
	}
}

func TestCheckTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
	})

	start := time.Now()
	_, err = Check(ln.Addr().String(), Options{Timeout: 150 * time.Millisecond})
	if err == nil {
		t.Fatal("Check on silent server returned nil error")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Check took %v, want timeout near 150ms", elapsed)
	}
	if !strings.Contains(strings.ToLower(err.Error()), "timeout") && !strings.Contains(strings.ToLower(err.Error()), "deadline") {
		t.Logf("timeout error text: %v", err)
	}
}

func TestCheckZeroNowUsesCurrentTime(t *testing.T) {
	ca := newTestCA(t)
	cert := newLeaf(t, ca, certSpec{})
	addr := startTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: aeadECDSA()})

	rep, err := Check(addr, Options{SNI: "localhost", RootCAs: ca.pool})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if _, err := time.Parse(time.RFC3339, rep.ScannedAt); err != nil {
		t.Errorf("scanned at %q is not RFC3339: %v", rep.ScannedAt, err)
	}
	if len(rep.Findings) != 0 {
		t.Errorf("findings = %v, want none", findingIDs(rep.Findings))
	}
}

func TestWeakCipherCandidates(t *testing.T) {
	ids := WeakCipherCandidates()
	if len(ids) == 0 {
		t.Fatal("no weak cipher candidates")
	}
	seen := map[uint16]bool{}
	names := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			t.Errorf("duplicate candidate ID %d", id)
		}
		seen[id] = true
		name := tls.CipherSuiteName(id)
		names[name] = true
		if !IsWeakCipherName(name) {
			t.Errorf("candidate %s is not weak", name)
		}
	}
	if !names["TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"] {
		t.Error("missing TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA")
	}
	if !names["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"] {
		t.Error("missing TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")
	}
	for name := range names {
		if strings.Contains(name, "GCM") || strings.Contains(name, "CHACHA") || strings.Contains(name, "CBC_SHA256") || strings.Contains(name, "CBC_SHA384") {
			t.Errorf("strong suite %s offered as weak candidate", name)
		}
	}
}

func TestParseHSTSMaxAge(t *testing.T) {
	cases := []struct {
		header string
		want   int
	}{
		{"max-age=63072000; includeSubDomains", 63072000},
		{`max-age="31536000"`, 31536000},
		{"MAX-AGE=60", 60},
		{"max-age=0", 0},
		{"includeSubDomains", 0},
		{"max-age=abc", 0},
		{"", 0},
		{"max-age=15551999; preload", 15551999},
	}
	for _, tc := range cases {
		if got := parseHSTSMaxAge(tc.header); got != tc.want {
			t.Errorf("parseHSTSMaxAge(%q) = %d, want %d", tc.header, got, tc.want)
		}
	}
}

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Deelade/tlsaudit"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func mainTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func mainTestSuites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	}
}

func startMainTLSServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func startMainHTTPSServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: mainTestSuites()}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	srv := &http.Server{Handler: handler, TLSConfig: cfg, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(tls.NewListener(raw, cfg)) }()
	t.Cleanup(func() { _ = srv.Close() })
	return raw.Addr().String()
}

func startMainSelfSignedServer(t *testing.T) string {
	t.Helper()
	cert := mainTestCert(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, CipherSuites: mainTestSuites()}
	return startMainTLSServer(t, cfg)
}

func TestNoArgsExits2(t *testing.T) {
	code, stdout, stderr := runCLI()
	if code != 2 || stdout != "" || !strings.Contains(stderr, "Usage:") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestVersionCommand(t *testing.T) {
	code, stdout, stderr := runCLI("version")
	if code != 0 || stdout != "tlsaudit 0.1.0\n" || stderr != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestVersionFlag(t *testing.T) {
	code, stdout, _ := runCLI("--version")
	if code != 0 || stdout != "tlsaudit 0.1.0\n" {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}

func TestHelpCommand(t *testing.T) {
	code, stdout, _ := runCLI("help")
	if code != 0 || !strings.Contains(stdout, "Usage:") || !strings.Contains(stdout, "tlsaudit <host:port>") {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}

func TestHelpFlags(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		code, stdout, _ := runCLI(flag)
		if code != 0 || !strings.Contains(stdout, "Usage:") {
			t.Errorf("%s: code=%d stdout=%q", flag, code, stdout)
		}
	}
}

func TestRulesTextListsAllRules(t *testing.T) {
	code, stdout, stderr := runCLI("rules")
	if code != 0 || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if n := strings.Count(stdout, "\nTLS-") + 1; n != 15 {
		t.Errorf("rule lines = %d, want 15", n)
	}
	if !strings.HasPrefix(stdout, "TLS-001 ") {
		t.Errorf("rules output start = %q", stdout[:20])
	}
	for _, want := range []string{"TLS-001 critical", "TLS-011 high", "TLS-012 low", "TLS-015 low"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("rules output missing %q", want)
		}
	}
}

func TestRulesJSON(t *testing.T) {
	code, stdout, stderr := runCLI("rules", "--format", "json")
	if code != 0 || stderr != "" {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var rules []tlsaudit.Rule
	if err := json.Unmarshal([]byte(stdout), &rules); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(rules) != 15 || rules[0].ID != "TLS-001" || rules[14].ID != "TLS-015" {
		t.Fatalf("rules = %d, first=%q last=%q", len(rules), rules[0].ID, rules[len(rules)-1].ID)
	}
}

func TestRulesInvalidFormat(t *testing.T) {
	code, _, stderr := runCLI("rules", "--format", "xml")
	if code != 2 || !strings.Contains(stderr, "invalid --format") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestRulesUnexpectedArgument(t *testing.T) {
	code, _, stderr := runCLI("rules", "extra")
	if code != 2 || !strings.Contains(stderr, "unexpected arguments") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestRulesHelp(t *testing.T) {
	code, _, _ := runCLI("rules", "--help")
	if code != 0 {
		t.Fatalf("code=%d, want 0", code)
	}
}

func TestScanMissingTarget(t *testing.T) {
	code, _, stderr := runCLI("--format", "json")
	if code != 2 || !strings.Contains(stderr, "exactly one target") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestScanTwoTargets(t *testing.T) {
	code, _, stderr := runCLI("127.0.0.1:1", "127.0.0.1:2")
	if code != 2 || !strings.Contains(stderr, "exactly one target") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestScanInvalidFormat(t *testing.T) {
	code, _, stderr := runCLI("127.0.0.1:1", "--format", "xml")
	if code != 2 || !strings.Contains(stderr, "invalid --format") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestScanInvalidMinSeverity(t *testing.T) {
	code, _, stderr := runCLI("127.0.0.1:1", "--min-severity", "urgent")
	if code != 2 || !strings.Contains(stderr, "invalid --min-severity") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestScanInvalidTimeout(t *testing.T) {
	code, _, _ := runCLI("127.0.0.1:1", "--timeout", "soon")
	if code != 2 {
		t.Fatalf("code=%d, want 2", code)
	}
}

func TestScanZeroTimeout(t *testing.T) {
	code, _, stderr := runCLI("127.0.0.1:1", "--timeout", "0s")
	if code != 2 || !strings.Contains(stderr, "--timeout must be greater than zero") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestScanNegativeTimeout(t *testing.T) {
	code, _, _ := runCLI("127.0.0.1:1", "--timeout", "-1s")
	if code != 2 {
		t.Fatalf("code=%d, want 2", code)
	}
}

func TestScanUnknownFlag(t *testing.T) {
	code, _, _ := runCLI("127.0.0.1:1", "--bogus")
	if code != 2 {
		t.Fatalf("code=%d, want 2", code)
	}
}

func TestScanBadTargets(t *testing.T) {
	for _, target := range []string{"localhost", "localhost:0", "localhost:70000", ":443"} {
		code, _, stderr := runCLI(target)
		if code != 2 || !strings.Contains(stderr, "tlsaudit:") {
			t.Errorf("target %q: code=%d stderr=%q", target, code, stderr)
		}
	}
}

func TestScanHelpAfterTarget(t *testing.T) {
	code, _, stderr := runCLI("127.0.0.1:1", "--help")
	if code != 0 || !strings.Contains(stderr, "Usage: tlsaudit <host:port>") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestScanSelfSignedExitCodes(t *testing.T) {
	addr := startMainSelfSignedServer(t)

	code, stdout, stderr := runCLI(addr, "--sni", "localhost")
	if code != 1 {
		t.Fatalf("default scan code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	for _, want := range []string{
		"tlsaudit report for " + addr,
		"score:        80/100 (C)",
		"findings (1):",
		"[high] TLS-007 Self-signed certificate",
		"self-signed:         yes",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("output missing %q\n%s", want, stdout)
		}
	}

	code, stdout, _ = runCLI(addr, "--sni", "localhost", "--min-severity", "critical")
	if code != 0 {
		t.Fatalf("critical threshold code=%d, want 0", code)
	}
	if !strings.Contains(stdout, "[high] TLS-007") {
		t.Errorf("threshold scan should still print all findings:\n%s", stdout)
	}
}

func TestScanJSONFlagsBeforeTarget(t *testing.T) {
	addr := startMainSelfSignedServer(t)
	code, stdout, stderr := runCLI("--format", "json", "--sni", "localhost", addr)
	if code != 1 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var rep tlsaudit.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("JSON output invalid: %v\n%s", err, stdout)
	}
	if rep.Target != addr || rep.SNI != "localhost" {
		t.Errorf("target/sni = %q/%q", rep.Target, rep.SNI)
	}
	if len(rep.Certificates) != 1 || !rep.Certificates[0].SelfSigned {
		t.Errorf("certificates = %+v", rep.Certificates)
	}
	var found bool
	for _, f := range rep.Findings {
		if f.RuleID == "TLS-007" {
			found = true
		}
	}
	if !found {
		t.Errorf("findings = %+v, want TLS-007", rep.Findings)
	}
}

func TestScanJSONFlagsAfterTargetWithEquals(t *testing.T) {
	addr := startMainSelfSignedServer(t)
	code, stdout, stderr := runCLI(addr, "--format=json", "--sni=localhost")
	if code != 1 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var rep tlsaudit.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("JSON output invalid: %v", err)
	}
	if rep.Target != addr || rep.Score != 80 || rep.Grade != "C" {
		t.Errorf("report = %s %d %s", rep.Target, rep.Score, rep.Grade)
	}
}

func TestScanTLS10CriticalThreshold(t *testing.T) {
	cert := mainTestCert(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}
	addr := startMainTLSServer(t, cfg)

	code, stdout, stderr := runCLI(addr, "--sni", "localhost", "--min-severity", "critical")
	if code != 1 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "[critical] TLS-001 TLS 1.0 enabled") {
		t.Errorf("output missing TLS-001:\n%s", stdout)
	}
}

func TestScanHTTPFlagDetectsMissingHSTS(t *testing.T) {
	cert := mainTestCert(t)
	addr := startMainHTTPSServer(t, cert)

	code, stdout, stderr := runCLI(addr, "--sni", "localhost", "--format", "json", "--http")
	if code != 1 {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	var rep tlsaudit.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !rep.HSTS.Checked || rep.HSTS.Present || rep.HSTS.Error != "" {
		t.Errorf("hsts = %+v", rep.HSTS)
	}
	ids := map[string]bool{}
	for _, f := range rep.Findings {
		ids[f.RuleID] = true
	}
	if !ids["TLS-014"] || !ids["TLS-007"] {
		t.Errorf("findings = %+v, want TLS-014 and TLS-007", rep.Findings)
	}
}

func TestScanWithoutHTTPFlagSkipsHSTS(t *testing.T) {
	cert := mainTestCert(t)
	addr := startMainHTTPSServer(t, cert)

	code, stdout, _ := runCLI(addr, "--sni", "localhost", "--format", "json")
	if code != 1 {
		t.Fatalf("code=%d, want 1", code)
	}
	var rep tlsaudit.Report
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if rep.HSTS.Checked {
		t.Errorf("hsts = %+v, want not checked", rep.HSTS)
	}
	for _, f := range rep.Findings {
		if f.RuleID == "TLS-014" || f.RuleID == "TLS-015" {
			t.Errorf("unexpected HSTS finding %s", f.RuleID)
		}
	}
}

func TestScanUnreachableExits2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	code, stdout, stderr := runCLI(addr, "--timeout", "500ms")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "tlsaudit:") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestScanTimeoutExits2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var conns []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns = append(conns, c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		for _, c := range conns {
			_ = c.Close()
		}
	})

	start := time.Now()
	code, _, stderr := runCLI(ln.Addr().String(), "--timeout", "150ms")
	if code != 2 || !strings.Contains(stderr, "tlsaudit:") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("scan took %v, want timeout near 150ms", elapsed)
	}
}

func TestReorderFlags(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"host:443", "--format", "json", "--http"}, []string{"--format", "json", "--http", "host:443"}},
		{[]string{"--sni", "x", "host:443"}, []string{"--sni", "x", "host:443"}},
		{[]string{"host:443", "--sni=localhost", "--min-severity=high"}, []string{"--sni=localhost", "--min-severity=high", "host:443"}},
		{[]string{"host:443"}, []string{"host:443"}},
		{[]string{"host:443", "--", "--weird"}, []string{"host:443", "--weird"}},
	}
	for _, tc := range cases {
		got := reorder(tc.in)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("reorder(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

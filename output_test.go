package tlsaudit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func sampleReport() *Report {
	rep := cleanReport()
	rep.Connection = ConnectionInfo{Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", ALPN: "h2", ServerName: "example.com"}
	rep.ScannedAt = "2026-12-20T00:00:00Z"
	Evaluate(rep)
	return rep
}

func TestFormatTextCleanReport(t *testing.T) {
	out := FormatText(sampleReport())
	for _, want := range []string{
		"tlsaudit report for example.com:443",
		"sni:          example.com",
		"scanned at:   2026-12-20T00:00:00Z",
		"connection:   TLS 1.3 / TLS_AES_128_GCM_SHA256 / ALPN h2",
		"versions:     TLS 1.0=no TLS 1.1=no TLS 1.2=yes TLS 1.3=yes",
		"weak ciphers: none",
		"hsts:         not checked (use --http)",
		"certificate 0: CN=localhost",
		"issuer:              CN=Test CA",
		"key:                 ECDSA 256-bit, signature ECDSA-SHA256",
		"names:               localhost",
		"self-signed:         no",
		"unknown authority:   no",
		"score:        100/100 (A)",
		"findings:     none",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
}

func TestFormatTextWithoutALPN(t *testing.T) {
	rep := sampleReport()
	rep.Connection.ALPN = ""
	out := FormatText(rep)
	if strings.Contains(out, "ALPN") {
		t.Errorf("output mentions ALPN when empty:\n%s", out)
	}
	if !strings.Contains(out, "connection:   TLS 1.3 / TLS_AES_128_GCM_SHA256\n") {
		t.Errorf("connection line wrong:\n%s", out)
	}
}

func TestFormatTextWithFindings(t *testing.T) {
	rep := sampleReport()
	rep.Versions.TLS10 = true
	rep.WeakCiphers = []string{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}
	rep.HSTS = HSTSInfo{Checked: true}
	Evaluate(rep)
	out := FormatText(rep)
	for _, want := range []string{
		"weak ciphers: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
		"hsts:         missing",
		"findings (3):",
		"[critical] TLS-001 TLS 1.0 enabled",
		"Server accepted a TLS 1.0 handshake.",
		"fix: Disable TLS 1.0 and require TLS 1.2 or TLS 1.3.",
		"[high] TLS-011 Weak cipher suite offered",
		"Server accepted weak cipher suite(s): TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA.",
		"[medium] TLS-014 HSTS header missing",
		"score:        35/100 (F)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
}

func TestFormatTextHSTSStates(t *testing.T) {
	rep := sampleReport()
	rep.HSTS = HSTSInfo{Checked: true, Error: "connection reset"}
	if out := FormatText(rep); !strings.Contains(out, "hsts:         check failed: connection reset") {
		t.Errorf("error state missing:\n%s", out)
	}
	rep.HSTS = HSTSInfo{Checked: true, Present: true, MaxAge: 63072000, Header: "max-age=63072000; includeSubDomains"}
	if out := FormatText(rep); !strings.Contains(out, "hsts:         max-age=63072000; includeSubDomains") {
		t.Errorf("present state missing:\n%s", out)
	}
}

func TestFormatTextCertificateDetails(t *testing.T) {
	rep := sampleReport()
	rep.Certificates[0].SelfSigned = true
	rep.Certificates[0].UnknownAuthority = false
	rep.Certificates[0].DaysToExpiry = 5
	Evaluate(rep)
	out := FormatText(rep)
	for _, want := range []string{
		"self-signed:         yes",
		"(5 days left)",
		"[high] TLS-007 Self-signed certificate",
		"[high] TLS-004 Certificate expires within 14 days",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
}

func TestFormatTextMultipleCertificates(t *testing.T) {
	rep := sampleReport()
	inter := cleanCert()
	inter.Subject = "CN=Intermediate"
	rep.Certificates = append(rep.Certificates, inter)
	Evaluate(rep)
	out := FormatText(rep)
	if !strings.Contains(out, "certificate 0: CN=localhost") || !strings.Contains(out, "certificate 1: CN=Intermediate") {
		t.Errorf("certificate list missing:\n%s", out)
	}
}

func TestFormatJSONRoundTrip(t *testing.T) {
	rep := sampleReport()
	rep.WeakCiphers = []string{"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"}
	rep.HSTS = HSTSInfo{Checked: true, Present: true, MaxAge: 60, Header: "max-age=60"}
	rep.Versions.TLS11 = true
	Evaluate(rep)

	data, err := FormatJSON(rep)
	if err != nil {
		t.Fatalf("FormatJSON: %v", err)
	}
	if !strings.HasPrefix(string(data), "{\n  \"target\": \"example.com:443\"") {
		t.Errorf("unexpected JSON start:\n%s", string(data)[:80])
	}
	var got Report
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Target != rep.Target || got.SNI != rep.SNI || got.ScannedAt != rep.ScannedAt {
		t.Errorf("header mismatch: %+v", got)
	}
	if !reflect.DeepEqual(got.Connection, rep.Connection) {
		t.Errorf("connection = %+v, want %+v", got.Connection, rep.Connection)
	}
	if len(got.Certificates) != 1 || !reflect.DeepEqual(got.Certificates, rep.Certificates) {
		t.Errorf("certificates = %+v", got.Certificates)
	}
	if got.Versions != rep.Versions {
		t.Errorf("versions = %+v", got.Versions)
	}
	if len(got.WeakCiphers) != 1 || got.WeakCiphers[0] != rep.WeakCiphers[0] {
		t.Errorf("weak ciphers = %v", got.WeakCiphers)
	}
	if got.HSTS != rep.HSTS {
		t.Errorf("hsts = %+v, want %+v", got.HSTS, rep.HSTS)
	}
	if got.Score != rep.Score || got.Grade != rep.Grade {
		t.Errorf("score/grade = %d/%s", got.Score, got.Grade)
	}
	if len(got.Findings) != len(rep.Findings) {
		t.Fatalf("findings = %d, want %d", len(got.Findings), len(rep.Findings))
	}
	for i := range got.Findings {
		if got.Findings[i] != rep.Findings[i] {
			t.Errorf("finding %d = %+v, want %+v", i, got.Findings[i], rep.Findings[i])
		}
	}
}

func TestFormatRulesText(t *testing.T) {
	out := FormatRulesText()
	for _, r := range AllRules() {
		if !strings.Contains(out, r.ID+" "+r.Severity) {
			t.Errorf("rules text missing rule %s", r.ID)
		}
		if !strings.Contains(out, r.Title) || !strings.Contains(out, r.Advice) {
			t.Errorf("rules text missing title or advice for %s", r.ID)
		}
	}
	if n := strings.Count(out, "\n"); n != 30 {
		t.Errorf("rules text has %d lines, want 30", n)
	}
}

func TestFormatRulesJSON(t *testing.T) {
	data, err := FormatRulesJSON()
	if err != nil {
		t.Fatalf("FormatRulesJSON: %v", err)
	}
	var got []Rule
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := AllRules()
	if len(got) != len(want) {
		t.Fatalf("rules = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("rule %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestVersionSupportString(t *testing.T) {
	cases := []struct {
		v    VersionSupport
		want string
	}{
		{VersionSupport{}, "TLS 1.0=no TLS 1.1=no TLS 1.2=no TLS 1.3=no"},
		{VersionSupport{TLS12: true}, "TLS 1.0=no TLS 1.1=no TLS 1.2=yes TLS 1.3=no"},
		{VersionSupport{TLS12: true, TLS13: true}, "TLS 1.0=no TLS 1.1=no TLS 1.2=yes TLS 1.3=yes"},
		{VersionSupport{TLS10: true, TLS11: true, TLS12: true, TLS13: true}, "TLS 1.0=yes TLS 1.1=yes TLS 1.2=yes TLS 1.3=yes"},
	}
	for _, tc := range cases {
		if got := tc.v.String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
	}
}

func TestVersionSupportSupported(t *testing.T) {
	if got := (VersionSupport{}).Supported(); len(got) != 0 {
		t.Errorf("Supported() = %v, want empty", got)
	}
	v := VersionSupport{TLS10: true, TLS12: true, TLS13: true}
	got := v.Supported()
	want := []string{"TLS 1.0", "TLS 1.2", "TLS 1.3"}
	if len(got) != len(want) {
		t.Fatalf("Supported() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("Supported() = %v, want %v", got, want)
		}
	}
}

func TestSeverityRankValidAndInvalid(t *testing.T) {
	cases := map[string]int{
		"low": 1, "LOW": 1, " medium ": 2, "high": 3, "critical": 4,
		"": 0, "unknown": 0, "crit": 0,
	}
	for sev, want := range cases {
		if got := SeverityRank(sev); got != want {
			t.Errorf("SeverityRank(%q) = %d, want %d", sev, got, want)
		}
		if got := ValidSeverity(sev); got != (want > 0) {
			t.Errorf("ValidSeverity(%q) = %v", sev, got)
		}
	}
}

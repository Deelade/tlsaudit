package tlsaudit

import (
	"strings"
	"testing"
)

func TestRuleTLS001Positive(t *testing.T) {
	rep := cleanReport()
	rep.Versions.TLS10 = true
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-001")
	if f.Severity != SeverityCritical || f.Title != "TLS 1.0 enabled" {
		t.Errorf("finding = %+v", f)
	}
	if !strings.Contains(f.Detail, "TLS 1.0") || f.Advice == "" {
		t.Errorf("detail/advice = %q / %q", f.Detail, f.Advice)
	}
}

func TestRuleTLS001Negative(t *testing.T) {
	rep := cleanReport()
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-001")
}

func TestRuleTLS002Positive(t *testing.T) {
	rep := cleanReport()
	rep.Versions.TLS11 = true
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-002")
	if f.Severity != SeverityHigh || !strings.Contains(f.Detail, "TLS 1.1") {
		t.Errorf("finding = %+v", f)
	}
}

func TestRuleTLS002Negative(t *testing.T) {
	rep := cleanReport()
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-002")
}

func TestRuleTLS003ExpiredCertificate(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].DaysToExpiry = -3
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-003")
	if f.Severity != SeverityCritical || !strings.Contains(f.Detail, "3 days ago") {
		t.Errorf("finding = %+v", f)
	}
	rejectFinding(t, rep, "TLS-004")
	rejectFinding(t, rep, "TLS-005")
}

func TestRuleTLS003ZeroDaysIsNotExpired(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].DaysToExpiry = 0
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-003")
	requireFinding(t, rep, "TLS-004")
}

func TestRuleTLS004Within14Days(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].DaysToExpiry = 14
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-004")
	if f.Severity != SeverityHigh || !strings.Contains(f.Detail, "14 days left") {
		t.Errorf("finding = %+v", f)
	}
	rejectFinding(t, rep, "TLS-005")
}

func TestRuleTLS004Boundary15Days(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].DaysToExpiry = 15
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-004")
	requireFinding(t, rep, "TLS-005")
}

func TestRuleTLS005Within30Days(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].DaysToExpiry = 25
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-005")
	if f.Severity != SeverityMedium || !strings.Contains(f.Detail, "25 days left") {
		t.Errorf("finding = %+v", f)
	}
	rejectFinding(t, rep, "TLS-004")
}

func TestRuleTLS005Boundary31Days(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].DaysToExpiry = 31
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-004")
	rejectFinding(t, rep, "TLS-005")
}

func TestRuleTLS006HostnameMismatch(t *testing.T) {
	rep := cleanReport()
	rep.HostnameMismatch = true
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-006")
	if f.Severity != SeverityHigh || !strings.Contains(f.Detail, "example.com") {
		t.Errorf("finding = %+v", f)
	}
}

func TestRuleTLS006Negative(t *testing.T) {
	rep := cleanReport()
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-006")
}

func TestRuleTLS007SelfSigned(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].SelfSigned = true
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-007")
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %s, want high", f.Severity)
	}
	rejectFinding(t, rep, "TLS-008")
}

func TestRuleTLS007Negative(t *testing.T) {
	rep := cleanReport()
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-007")
}

func TestRuleTLS008UnknownAuthority(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].UnknownAuthority = true
	rep.Certificates[0].TrustError = "x509: certificate signed by unknown authority"
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-008")
	if f.Severity != SeverityMedium || !strings.Contains(f.Detail, "unknown authority") {
		t.Errorf("finding = %+v", f)
	}
}

func TestRuleTLS008NotReportedForSelfSigned(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].SelfSigned = true
	rep.Certificates[0].UnknownAuthority = true
	Evaluate(rep)
	requireFinding(t, rep, "TLS-007")
	rejectFinding(t, rep, "TLS-008")
}

func TestRuleTLS009WeakSignatures(t *testing.T) {
	cases := []struct {
		alg  string
		want bool
	}{
		{"SHA1-RSA", true},
		{"ECDSA-SHA1", true},
		{"MD5-RSA", true},
		{"DSA-SHA1", true},
		{"SHA256-RSA", false},
		{"ECDSA-SHA256", false},
		{"SHA384-RSA", false},
		{"SHA512-RSA", false},
		{"PureEd25519", false},
	}
	for _, tc := range cases {
		rep := cleanReport()
		rep.Certificates[0].SignatureAlgorithm = tc.alg
		Evaluate(rep)
		if got := hasRule(rep.Findings, "TLS-009"); got != tc.want {
			t.Errorf("algorithm %q: TLS-009 = %v, want %v", tc.alg, got, tc.want)
		}
	}
}

func TestRuleTLS009IntermediateCertificate(t *testing.T) {
	rep := cleanReport()
	inter := cleanCert()
	inter.Subject = "CN=Old Intermediate"
	inter.SignatureAlgorithm = "SHA1-RSA"
	rep.Certificates = append(rep.Certificates, inter)
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-009")
	if !strings.Contains(f.Detail, "CN=Old Intermediate") {
		t.Errorf("detail = %q", f.Detail)
	}
}

func TestRuleTLS010WeakKeys(t *testing.T) {
	cases := []struct {
		keyType string
		bits    int
		want    bool
	}{
		{"RSA", 1024, true},
		{"RSA", 1023, true},
		{"RSA", 2048, false},
		{"RSA", 4096, false},
		{"RSA", 0, false},
		{"ECDSA", 224, true},
		{"ECDSA", 192, true},
		{"ECDSA", 256, false},
		{"ECDSA", 384, false},
		{"ECDSA", 0, false},
		{"Ed25519", 256, false},
		{"unknown", 0, false},
	}
	for _, tc := range cases {
		rep := cleanReport()
		rep.Certificates[0].KeyType = tc.keyType
		rep.Certificates[0].KeyBits = tc.bits
		Evaluate(rep)
		if got := hasRule(rep.Findings, "TLS-010"); got != tc.want {
			t.Errorf("%s %d-bit: TLS-010 = %v, want %v", tc.keyType, tc.bits, got, tc.want)
		}
	}
}

func TestRuleTLS010Detail(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].KeyType = "RSA"
	rep.Certificates[0].KeyBits = 1024
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-010")
	if f.Severity != SeverityHigh || !strings.Contains(f.Detail, "RSA 1024-bit") {
		t.Errorf("finding = %+v", f)
	}
}

func TestRuleTLS011WeakCiphers(t *testing.T) {
	rep := cleanReport()
	rep.WeakCiphers = []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"}
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-011")
	if f.Severity != SeverityHigh {
		t.Errorf("severity = %s", f.Severity)
	}
	if !strings.Contains(f.Detail, "TLS_RSA_WITH_3DES_EDE_CBC_SHA") || !strings.Contains(f.Detail, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA") {
		t.Errorf("detail = %q", f.Detail)
	}
}

func TestRuleTLS011Negative(t *testing.T) {
	rep := cleanReport()
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-011")
}

func TestRuleTLS012NoTLS13(t *testing.T) {
	rep := cleanReport()
	rep.Versions.TLS13 = false
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-012")
	if f.Severity != SeverityLow || !strings.Contains(f.Detail, "TLS 1.3") {
		t.Errorf("finding = %+v", f)
	}
}

func TestRuleTLS012Negative(t *testing.T) {
	rep := cleanReport()
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-012")
}

func TestRuleTLS013LongLifetime(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].LifetimeDays = 826
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-013")
	if f.Severity != SeverityLow || !strings.Contains(f.Detail, "826") {
		t.Errorf("finding = %+v", f)
	}
}

func TestRuleTLS013Boundary825Days(t *testing.T) {
	rep := cleanReport()
	rep.Certificates[0].LifetimeDays = 825
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-013")
}

func TestRuleTLS014HSTSMissing(t *testing.T) {
	rep := cleanReport()
	rep.HSTS = HSTSInfo{Checked: true}
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-014")
	if f.Severity != SeverityMedium || !strings.Contains(f.Detail, "Strict-Transport-Security") {
		t.Errorf("finding = %+v", f)
	}
}

func TestRuleTLS014NotReportedWhenNotChecked(t *testing.T) {
	rep := cleanReport()
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-014")
}

func TestRuleTLS014NotReportedWhenCheckFailed(t *testing.T) {
	rep := cleanReport()
	rep.HSTS = HSTSInfo{Checked: true, Error: "connection refused"}
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-014")
	rejectFinding(t, rep, "TLS-015")
}

func TestRuleTLS015HSTSShort(t *testing.T) {
	rep := cleanReport()
	rep.HSTS = HSTSInfo{Checked: true, Present: true, MaxAge: 15551999, Header: "max-age=15551999"}
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-015")
	if f.Severity != SeverityLow || !strings.Contains(f.Detail, "15551999") {
		t.Errorf("finding = %+v", f)
	}
	rejectFinding(t, rep, "TLS-014")
}

func TestRuleTLS015BoundaryExact(t *testing.T) {
	rep := cleanReport()
	rep.HSTS = HSTSInfo{Checked: true, Present: true, MaxAge: HSTSMinMaxAge, Header: "max-age=15552000"}
	Evaluate(rep)
	rejectFinding(t, rep, "TLS-015")
}

func TestRuleTLS015PresentWithoutMaxAge(t *testing.T) {
	rep := cleanReport()
	rep.HSTS = HSTSInfo{Checked: true, Present: true, MaxAge: 0, Header: "includeSubDomains"}
	Evaluate(rep)
	f := requireFinding(t, rep, "TLS-015")
	if !strings.Contains(f.Detail, "0 seconds") {
		t.Errorf("detail = %q", f.Detail)
	}
}

func TestEvaluateCleanReport(t *testing.T) {
	rep := cleanReport()
	findings := Evaluate(rep)
	if len(findings) != 0 || rep.Findings == nil {
		t.Fatalf("findings = %v", findings)
	}
	if rep.Score != 100 || rep.Grade != "A" {
		t.Errorf("score/grade = %d/%s, want 100/A", rep.Score, rep.Grade)
	}
}

func TestEvaluateSortsBySeverityThenID(t *testing.T) {
	rep := cleanReport()
	rep.Versions = VersionSupport{TLS10: true, TLS11: true, TLS12: true, TLS13: false}
	rep.WeakCiphers = []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}
	rep.HSTS = HSTSInfo{Checked: true}
	Evaluate(rep)
	want := []string{"TLS-001", "TLS-002", "TLS-011", "TLS-014", "TLS-012"}
	got := findingIDs(rep.Findings)
	if len(got) != len(want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("findings = %v, want %v", got, want)
		}
	}
	if rep.Score != 100-35-20-20-10-3 {
		t.Errorf("score = %d, want 12", rep.Score)
	}
	if rep.Grade != "F" {
		t.Errorf("grade = %s, want F", rep.Grade)
	}
}

func TestEvaluateNoCertificates(t *testing.T) {
	rep := &Report{Versions: VersionSupport{TLS12: true, TLS13: true}, Certificates: []CertInfo{}, WeakCiphers: []string{}}
	Evaluate(rep)
	if len(rep.Findings) != 0 || rep.Score != 100 {
		t.Errorf("findings = %v score = %d, want none / 100", findingIDs(rep.Findings), rep.Score)
	}
}

func TestEvaluateCertRulesSkippedWithoutCertificates(t *testing.T) {
	rep := &Report{Versions: VersionSupport{TLS12: true, TLS13: false}}
	Evaluate(rep)
	got := findingIDs(rep.Findings)
	if len(got) != 1 || got[0] != "TLS-012" {
		t.Fatalf("findings = %v, want [TLS-012]", got)
	}
}

func TestScoreFindingsTable(t *testing.T) {
	mk := func(severities ...string) []Finding {
		out := make([]Finding, 0, len(severities))
		for _, s := range severities {
			out = append(out, Finding{Severity: s})
		}
		return out
	}
	cases := []struct {
		name     string
		findings []Finding
		score    int
		grade    string
	}{
		{"none", nil, 100, "A"},
		{"low", mk(SeverityLow), 97, "A"},
		{"medium", mk(SeverityMedium), 90, "B"},
		{"medium and low", mk(SeverityMedium, SeverityLow), 87, "B"},
		{"high", mk(SeverityHigh), 80, "C"},
		{"critical", mk(SeverityCritical), 65, "D"},
		{"critical and high", mk(SeverityCritical, SeverityHigh), 45, "F"},
		{"two critical", mk(SeverityCritical, SeverityCritical), 30, "F"},
		{"all levels", mk(SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow), 32, "F"},
		{"floor at zero", mk(SeverityCritical, SeverityCritical, SeverityCritical, SeverityHigh), 0, "F"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, grade := ScoreFindings(tc.findings)
			if score != tc.score || grade != tc.grade {
				t.Errorf("ScoreFindings(%s) = %d/%s, want %d/%s", tc.name, score, grade, tc.score, tc.grade)
			}
		})
	}
}

func TestGradeForScoreBoundaries(t *testing.T) {
	cases := map[int]string{100: "A", 95: "A", 94: "B", 85: "B", 84: "C", 70: "C", 69: "D", 55: "D", 54: "F", 0: "F"}
	for score, want := range cases {
		if got := GradeForScore(score); got != want {
			t.Errorf("GradeForScore(%d) = %s, want %s", score, got, want)
		}
	}
}

func TestAllRulesCatalog(t *testing.T) {
	all := AllRules()
	if len(all) != 15 {
		t.Fatalf("rule count = %d, want 15", len(all))
	}
	seen := map[string]bool{}
	for i, r := range all {
		wantID := "TLS-00" + string(rune('1'+i))
		if i >= 9 {
			wantID = "TLS-0" + string(rune('1'+i))
		}
		if len(wantID) != 7 {
			wantID = r.ID
		}
		if seen[r.ID] {
			t.Errorf("duplicate rule ID %s", r.ID)
		}
		seen[r.ID] = true
		if !ValidSeverity(r.Severity) {
			t.Errorf("%s has invalid severity %q", r.ID, r.Severity)
		}
		if r.Title == "" || r.Advice == "" {
			t.Errorf("%s has empty title or advice", r.ID)
		}
		found, ok := RuleByID(r.ID)
		if !ok || found != r {
			t.Errorf("RuleByID(%s) = %+v, %v", r.ID, found, ok)
		}
	}
	for n := 1; n <= 15; n++ {
		id := "TLS-0" + twoDigits(n)
		if !seen[id] {
			t.Errorf("missing expected rule ID %s", id)
		}
	}
	if _, ok := RuleByID("TLS-999"); ok {
		t.Error("RuleByID found TLS-999")
	}
	if _, ok := RuleByID(""); ok {
		t.Error("RuleByID found empty ID")
	}
}

func twoDigits(n int) string {
	if n < 10 {
		return "0" + string(rune('0'+n))
	}
	return string(rune('0'+n/10)) + string(rune('0'+n%10))
}

func TestAllRulesReturnsCopy(t *testing.T) {
	all := AllRules()
	all[0].Title = "changed"
	if AllRules()[0].Title == "changed" {
		t.Error("AllRules returned a shared slice")
	}
}

func TestRuleSeverities(t *testing.T) {
	want := map[string]string{
		"TLS-001": SeverityCritical,
		"TLS-002": SeverityHigh,
		"TLS-003": SeverityCritical,
		"TLS-004": SeverityHigh,
		"TLS-005": SeverityMedium,
		"TLS-006": SeverityHigh,
		"TLS-007": SeverityHigh,
		"TLS-008": SeverityMedium,
		"TLS-009": SeverityHigh,
		"TLS-010": SeverityHigh,
		"TLS-011": SeverityHigh,
		"TLS-012": SeverityLow,
		"TLS-013": SeverityLow,
		"TLS-014": SeverityMedium,
		"TLS-015": SeverityLow,
	}
	if len(want) != len(AllRules()) {
		t.Fatalf("severity table has %d entries, catalog has %d", len(want), len(AllRules()))
	}
	for id, sev := range want {
		r, ok := RuleByID(id)
		if !ok {
			t.Errorf("missing rule %s", id)
			continue
		}
		if r.Severity != sev {
			t.Errorf("%s severity = %s, want %s", id, r.Severity, sev)
		}
	}
}

func TestMaxSeverity(t *testing.T) {
	cases := []struct {
		findings []Finding
		want     string
	}{
		{nil, ""},
		{[]Finding{{Severity: SeverityLow}}, SeverityLow},
		{[]Finding{{Severity: SeverityLow}, {Severity: SeverityMedium}}, SeverityMedium},
		{[]Finding{{Severity: SeverityHigh}, {Severity: SeverityCritical}, {Severity: SeverityLow}}, SeverityCritical},
		{[]Finding{{Severity: SeverityHigh}, {Severity: SeverityHigh}}, SeverityHigh},
	}
	for _, tc := range cases {
		if got := MaxSeverity(tc.findings); got != tc.want {
			t.Errorf("MaxSeverity(%v) = %q, want %q", tc.findings, got, tc.want)
		}
	}
}

func TestHasFindingAtOrAbove(t *testing.T) {
	medium := []Finding{{Severity: SeverityMedium}}
	cases := []struct {
		findings []Finding
		min      string
		want     bool
	}{
		{nil, SeverityLow, false},
		{medium, SeverityLow, true},
		{medium, SeverityMedium, true},
		{medium, SeverityHigh, false},
		{medium, SeverityCritical, false},
		{[]Finding{{Severity: SeverityCritical}}, SeverityCritical, true},
		{[]Finding{{Severity: SeverityLow}}, "bogus", false},
		{[]Finding{{Severity: SeverityLow}}, "", false},
	}
	for _, tc := range cases {
		if got := HasFindingAtOrAbove(tc.findings, tc.min); got != tc.want {
			t.Errorf("HasFindingAtOrAbove(%v, %q) = %v, want %v", tc.findings, tc.min, got, tc.want)
		}
	}
}

func TestIsWeakSignature(t *testing.T) {
	cases := map[string]bool{
		"SHA1-RSA":     true,
		"ECDSA-SHA1":   true,
		"MD5-RSA":      true,
		"md5-rsa":      true,
		"DSA-SHA1":     true,
		"SHA256-RSA":   false,
		"ECDSA-SHA256": false,
		"ECDSA-SHA384": false,
		"SHA512-RSA":   false,
		"PureEd25519":  false,
		"":             false,
	}
	for alg, want := range cases {
		if got := IsWeakSignature(alg); got != want {
			t.Errorf("IsWeakSignature(%q) = %v, want %v", alg, got, want)
		}
	}
}

func TestIsWeakKey(t *testing.T) {
	cases := []struct {
		cert CertInfo
		want bool
	}{
		{CertInfo{KeyType: "RSA", KeyBits: 1024}, true},
		{CertInfo{KeyType: "rsa", KeyBits: 2047}, true},
		{CertInfo{KeyType: "RSA", KeyBits: 2048}, false},
		{CertInfo{KeyType: "RSA", KeyBits: 0}, false},
		{CertInfo{KeyType: "ECDSA", KeyBits: 224}, true},
		{CertInfo{KeyType: "ECDSA", KeyBits: 256}, false},
		{CertInfo{KeyType: "ECDSA", KeyBits: 0}, false},
		{CertInfo{KeyType: "Ed25519", KeyBits: 256}, false},
		{CertInfo{KeyType: "unknown", KeyBits: 128}, false},
	}
	for _, tc := range cases {
		if got := IsWeakKey(tc.cert); got != tc.want {
			t.Errorf("IsWeakKey(%+v) = %v, want %v", tc.cert, got, tc.want)
		}
	}
}

func TestIsWeakCipherName(t *testing.T) {
	cases := map[string]bool{
		"TLS_RSA_WITH_RC4_128_SHA":                    true,
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA":               true,
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA":        true,
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA":          true,
		"tls_ecdhe_rsa_with_aes_128_cbc_sha":          true,
		"TLS_RSA_WITH_AES_128_CBC_SHA":                true,
		"TLS_RSA_WITH_AES_128_CBC_SHA256":             false,
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256":       false,
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256":     false,
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256": false,
		"TLS_AES_256_GCM_SHA384":                      false,
		"":                                            false,
	}
	for name, want := range cases {
		if got := IsWeakCipherName(name); got != want {
			t.Errorf("IsWeakCipherName(%q) = %v, want %v", name, got, want)
		}
	}
}

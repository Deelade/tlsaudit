package tlsaudit

import (
	"fmt"
	"sort"
	"strings"
)

// Limits used by the rules.
const (
	// MinRSABits is the smallest acceptable RSA key size.
	MinRSABits = 2048
	// MinECDSABits is the smallest acceptable ECDSA key size.
	MinECDSABits = 256
	// MaxCertLifetimeDays is the longest acceptable certificate validity in days.
	MaxCertLifetimeDays = 825
	// HSTSMinMaxAge is the recommended minimum HSTS max-age in seconds (180 days).
	HSTSMinMaxAge = 15552000
)

var rules = []Rule{
	{"TLS-001", SeverityCritical, "TLS 1.0 enabled", "Disable TLS 1.0 and require TLS 1.2 or TLS 1.3."},
	{"TLS-002", SeverityHigh, "TLS 1.1 enabled", "Disable TLS 1.1 and require TLS 1.2 or TLS 1.3."},
	{"TLS-003", SeverityCritical, "Certificate expired", "Renew the certificate and deploy the new one."},
	{"TLS-004", SeverityHigh, "Certificate expires within 14 days", "Renew the certificate now and automate renewal."},
	{"TLS-005", SeverityMedium, "Certificate expires within 30 days", "Renew the certificate and automate rotation."},
	{"TLS-006", SeverityHigh, "Hostname mismatch", "Use a certificate whose DNS names or IP addresses match the host."},
	{"TLS-007", SeverityHigh, "Self-signed certificate", "Replace the certificate with one issued by a trusted CA."},
	{"TLS-008", SeverityMedium, "Unknown certificate authority", "Install the issuing CA in the trust store or use a public CA."},
	{"TLS-009", SeverityHigh, "Weak certificate signature algorithm", "Reissue certificates with SHA-256 or a stronger signature algorithm."},
	{"TLS-010", SeverityHigh, "Weak certificate key size", "Use an RSA key of at least 2048 bits or an ECDSA key of at least 256 bits."},
	{"TLS-011", SeverityHigh, "Weak cipher suite offered", "Disable RC4, 3DES and CBC-SHA1 suites and keep AEAD suites."},
	{"TLS-012", SeverityLow, "TLS 1.3 not supported", "Enable TLS 1.3 on the server."},
	{"TLS-013", SeverityLow, "Certificate lifetime longer than 825 days", "Issue certificates valid for 825 days or less."},
	{"TLS-014", SeverityMedium, "HSTS header missing", "Send Strict-Transport-Security with max-age of at least 15552000 seconds."},
	{"TLS-015", SeverityLow, "HSTS max-age too short", "Set HSTS max-age to at least 15552000 seconds (180 days)."},
}

// AllRules returns a copy of the rule catalog.
func AllRules() []Rule {
	out := make([]Rule, len(rules))
	copy(out, rules)
	return out
}

// RuleByID looks up one rule in the catalog.
func RuleByID(id string) (Rule, bool) {
	for _, r := range rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// IsWeakSignature reports whether a certificate signature algorithm uses MD5 or SHA-1.
func IsWeakSignature(algorithm string) bool {
	u := strings.ToUpper(algorithm)
	return strings.Contains(u, "MD5") || strings.Contains(u, "SHA1")
}

// IsWeakKey reports whether a certificate public key is too small.
func IsWeakKey(cert CertInfo) bool {
	switch strings.ToUpper(cert.KeyType) {
	case "RSA":
		return cert.KeyBits > 0 && cert.KeyBits < MinRSABits
	case "ECDSA":
		return cert.KeyBits > 0 && cert.KeyBits < MinECDSABits
	}
	return false
}

// IsWeakCipherName reports whether a cipher suite name is RC4, 3DES or CBC-SHA1.
func IsWeakCipherName(name string) bool {
	u := strings.ToUpper(name)
	if strings.Contains(u, "RC4") || strings.Contains(u, "3DES") {
		return true
	}
	return strings.Contains(u, "CBC_SHA") && !strings.Contains(u, "CBC_SHA256") && !strings.Contains(u, "CBC_SHA384")
}

// Evaluate applies every rule to a report and sets Findings, Score and Grade.
func Evaluate(rep *Report) []Finding {
	findings := make([]Finding, 0, 8)
	add := func(id, detail string) {
		r, ok := RuleByID(id)
		if !ok {
			return
		}
		findings = append(findings, Finding{
			RuleID:   r.ID,
			Severity: r.Severity,
			Title:    r.Title,
			Detail:   detail,
			Advice:   r.Advice,
		})
	}

	if rep.Versions.TLS10 {
		add("TLS-001", "Server accepted a TLS 1.0 handshake.")
	}
	if rep.Versions.TLS11 {
		add("TLS-002", "Server accepted a TLS 1.1 handshake.")
	}
	if len(rep.Certificates) > 0 {
		leaf := rep.Certificates[0]
		switch {
		case leaf.DaysToExpiry < 0:
			add("TLS-003", fmt.Sprintf("Certificate %q expired on %s (%d days ago).", leaf.Subject, leaf.NotAfter, -leaf.DaysToExpiry))
		case leaf.DaysToExpiry <= 14:
			add("TLS-004", fmt.Sprintf("Certificate %q expires on %s (%d days left).", leaf.Subject, leaf.NotAfter, leaf.DaysToExpiry))
		case leaf.DaysToExpiry <= 30:
			add("TLS-005", fmt.Sprintf("Certificate %q expires on %s (%d days left).", leaf.Subject, leaf.NotAfter, leaf.DaysToExpiry))
		}
		if rep.HostnameMismatch {
			add("TLS-006", fmt.Sprintf("Certificate %q does not match host %q.", leaf.Subject, rep.SNI))
		}
		if leaf.SelfSigned {
			add("TLS-007", fmt.Sprintf("Certificate %q is self-signed (subject equals issuer).", leaf.Subject))
		} else if leaf.UnknownAuthority {
			detail := "Certificate chain did not verify against trusted roots."
			if leaf.TrustError != "" {
				detail = "Certificate chain did not verify against trusted roots: " + leaf.TrustError + "."
			}
			add("TLS-008", detail)
		}
		var weakSigs []string
		for _, c := range rep.Certificates {
			if IsWeakSignature(c.SignatureAlgorithm) {
				weakSigs = append(weakSigs, fmt.Sprintf("%s (%s)", c.Subject, c.SignatureAlgorithm))
			}
		}
		if len(weakSigs) > 0 {
			add("TLS-009", "Weak signature algorithm on: "+strings.Join(weakSigs, "; ")+".")
		}
		var weakKeys []string
		for _, c := range rep.Certificates {
			if IsWeakKey(c) {
				weakKeys = append(weakKeys, fmt.Sprintf("%s (%s %d-bit)", c.Subject, c.KeyType, c.KeyBits))
			}
		}
		if len(weakKeys) > 0 {
			add("TLS-010", "Weak public key on: "+strings.Join(weakKeys, "; ")+".")
		}
		if leaf.LifetimeDays > MaxCertLifetimeDays {
			add("TLS-013", fmt.Sprintf("Certificate validity is %d days (limit is %d days).", leaf.LifetimeDays, MaxCertLifetimeDays))
		}
	}
	if len(rep.WeakCiphers) > 0 {
		add("TLS-011", "Server accepted weak cipher suite(s): "+strings.Join(rep.WeakCiphers, ", ")+".")
	}
	if !rep.Versions.TLS13 {
		add("TLS-012", "Server did not accept a TLS 1.3 handshake.")
	}
	if rep.HSTS.Checked && rep.HSTS.Error == "" {
		if !rep.HSTS.Present {
			add("TLS-014", "HTTPS response has no Strict-Transport-Security header.")
		} else if rep.HSTS.MaxAge < HSTSMinMaxAge {
			add("TLS-015", fmt.Sprintf("Strict-Transport-Security max-age is %d seconds; recommended minimum is %d.", rep.HSTS.MaxAge, HSTSMinMaxAge))
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	rep.Findings = findings
	rep.Score, rep.Grade = ScoreFindings(findings)
	return findings
}

// ScoreFindings computes the risk score (0-100) and letter grade from findings.
// Each finding subtracts a fixed penalty by severity: critical 35, high 20,
// medium 10, low 3. Grades: A >= 95, B >= 85, C >= 70, D >= 55, F below 55.
func ScoreFindings(findings []Finding) (int, string) {
	score := 100
	for _, f := range findings {
		switch SeverityRank(f.Severity) {
		case 4:
			score -= 35
		case 3:
			score -= 20
		case 2:
			score -= 10
		case 1:
			score -= 3
		}
	}
	if score < 0 {
		score = 0
	}
	return score, GradeForScore(score)
}

// GradeForScore maps a score to a letter grade.
func GradeForScore(score int) string {
	switch {
	case score >= 95:
		return "A"
	case score >= 85:
		return "B"
	case score >= 70:
		return "C"
	case score >= 55:
		return "D"
	default:
		return "F"
	}
}

// MaxSeverity returns the highest severity in findings, or "" when there are none.
func MaxSeverity(findings []Finding) string {
	best := ""
	for _, f := range findings {
		if SeverityRank(f.Severity) > SeverityRank(best) {
			best = strings.ToLower(f.Severity)
		}
	}
	return best
}

// HasFindingAtOrAbove reports whether any finding has at least the given severity.
func HasFindingAtOrAbove(findings []Finding, minSeverity string) bool {
	threshold := SeverityRank(minSeverity)
	if threshold == 0 {
		return false
	}
	for _, f := range findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

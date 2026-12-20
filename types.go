// Package tlsaudit audits a TLS endpoint: supported protocol versions,
// certificate chain, weak cipher suites, ALPN and optional HSTS headers.
// It returns findings with stable rule IDs, a risk score and a grade.
package tlsaudit

import "strings"

// Severity levels used by rules and findings.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

var severityRank = map[string]int{
	SeverityLow:      1,
	SeverityMedium:   2,
	SeverityHigh:     3,
	SeverityCritical: 4,
}

// SeverityRank returns 1 for low up to 4 for critical, and 0 for unknown values.
func SeverityRank(severity string) int {
	return severityRank[strings.ToLower(strings.TrimSpace(severity))]
}

// ValidSeverity reports whether severity is low, medium, high or critical.
func ValidSeverity(severity string) bool { return SeverityRank(severity) > 0 }

// Rule describes one check in the catalog.
type Rule struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Advice   string `json:"advice"`
}

// Finding is one rule hit for a scanned endpoint.
type Finding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Advice   string `json:"advice"`
}

// CertInfo is the summary of one certificate in the presented chain.
type CertInfo struct {
	Subject            string   `json:"subject"`
	Issuer             string   `json:"issuer"`
	DNSNames           []string `json:"dns_names"`
	NotBefore          string   `json:"not_before"`
	NotAfter           string   `json:"not_after"`
	DaysToExpiry       int      `json:"days_to_expiry"`
	LifetimeDays       int      `json:"lifetime_days"`
	KeyType            string   `json:"key_type"`
	KeyBits            int      `json:"key_bits"`
	SignatureAlgorithm string   `json:"signature_algorithm"`
	SelfSigned         bool     `json:"self_signed"`
	UnknownAuthority   bool     `json:"unknown_authority"`
	TrustError         string   `json:"trust_error,omitempty"`
}

// ConnectionInfo describes the main negotiated TLS connection.
type ConnectionInfo struct {
	Version     string `json:"version"`
	CipherSuite string `json:"cipher_suite"`
	ALPN        string `json:"alpn,omitempty"`
	ServerName  string `json:"server_name"`
}

// VersionSupport records which TLS protocol versions the server accepted.
type VersionSupport struct {
	TLS10 bool `json:"tls10"`
	TLS11 bool `json:"tls11"`
	TLS12 bool `json:"tls12"`
	TLS13 bool `json:"tls13"`
}

// String renders the version matrix like "TLS 1.0=no TLS 1.1=no ...".
func (v VersionSupport) String() string {
	mark := func(ok bool) string {
		if ok {
			return "yes"
		}
		return "no"
	}
	return "TLS 1.0=" + mark(v.TLS10) + " TLS 1.1=" + mark(v.TLS11) + " TLS 1.2=" + mark(v.TLS12) + " TLS 1.3=" + mark(v.TLS13)
}

// Supported returns the names of the accepted protocol versions.
func (v VersionSupport) Supported() []string {
	var out []string
	if v.TLS10 {
		out = append(out, "TLS 1.0")
	}
	if v.TLS11 {
		out = append(out, "TLS 1.1")
	}
	if v.TLS12 {
		out = append(out, "TLS 1.2")
	}
	if v.TLS13 {
		out = append(out, "TLS 1.3")
	}
	return out
}

// HSTSInfo describes the Strict-Transport-Security header probe.
type HSTSInfo struct {
	Checked bool   `json:"checked"`
	Present bool   `json:"present"`
	MaxAge  int    `json:"max_age"`
	Header  string `json:"header,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Report is the full result of auditing one endpoint.
type Report struct {
	Target           string         `json:"target"`
	SNI              string         `json:"sni"`
	ScannedAt        string         `json:"scanned_at"`
	Connection       ConnectionInfo `json:"connection"`
	Certificates     []CertInfo     `json:"certificates"`
	HostnameMismatch bool           `json:"hostname_mismatch"`
	Versions         VersionSupport `json:"versions"`
	WeakCiphers      []string       `json:"weak_ciphers"`
	HSTS             HSTSInfo       `json:"hsts"`
	Findings         []Finding      `json:"findings"`
	Score            int            `json:"score"`
	Grade            string         `json:"grade"`
}

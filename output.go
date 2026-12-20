package tlsaudit

import (
	"encoding/json"
	"fmt"
	"strings"
)

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// FormatText returns a human-readable report.
func FormatText(rep *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "tlsaudit report for %s\n", rep.Target)
	fmt.Fprintf(&b, "  sni:          %s\n", rep.SNI)
	fmt.Fprintf(&b, "  scanned at:   %s\n", rep.ScannedAt)
	conn := rep.Connection.Version + " / " + rep.Connection.CipherSuite
	if rep.Connection.ALPN != "" {
		conn += " / ALPN " + rep.Connection.ALPN
	}
	fmt.Fprintf(&b, "  connection:   %s\n", conn)
	fmt.Fprintf(&b, "  versions:     %s\n", rep.Versions.String())
	if len(rep.WeakCiphers) == 0 {
		fmt.Fprintf(&b, "  weak ciphers: none\n")
	} else {
		fmt.Fprintf(&b, "  weak ciphers: %s\n", strings.Join(rep.WeakCiphers, ", "))
	}
	switch {
	case !rep.HSTS.Checked:
		fmt.Fprintf(&b, "  hsts:         not checked (use --http)\n")
	case rep.HSTS.Error != "":
		fmt.Fprintf(&b, "  hsts:         check failed: %s\n", rep.HSTS.Error)
	case !rep.HSTS.Present:
		fmt.Fprintf(&b, "  hsts:         missing\n")
	default:
		fmt.Fprintf(&b, "  hsts:         %s\n", rep.HSTS.Header)
	}
	for i, c := range rep.Certificates {
		fmt.Fprintf(&b, "  certificate %d: %s\n", i, c.Subject)
		fmt.Fprintf(&b, "    issuer:              %s\n", c.Issuer)
		fmt.Fprintf(&b, "    valid:               %s to %s (%d days left)\n", c.NotBefore, c.NotAfter, c.DaysToExpiry)
		fmt.Fprintf(&b, "    key:                 %s %d-bit, signature %s\n", c.KeyType, c.KeyBits, c.SignatureAlgorithm)
		names := "none"
		if len(c.DNSNames) > 0 {
			names = strings.Join(c.DNSNames, ", ")
		}
		fmt.Fprintf(&b, "    names:               %s\n", names)
		fmt.Fprintf(&b, "    self-signed:         %s\n", yesNo(c.SelfSigned))
		fmt.Fprintf(&b, "    unknown authority:   %s\n", yesNo(c.UnknownAuthority))
	}
	fmt.Fprintf(&b, "  score:        %d/100 (%s)\n", rep.Score, rep.Grade)
	if len(rep.Findings) == 0 {
		fmt.Fprintf(&b, "  findings:     none\n")
		return b.String()
	}
	fmt.Fprintf(&b, "  findings (%d):\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "    [%s] %s %s\n", f.Severity, f.RuleID, f.Title)
		fmt.Fprintf(&b, "      %s\n", f.Detail)
		fmt.Fprintf(&b, "      fix: %s\n", f.Advice)
	}
	return b.String()
}

// FormatJSON returns the report as indented JSON.
func FormatJSON(rep *Report) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

// FormatRulesText returns the rule catalog as text lines.
func FormatRulesText() string {
	var b strings.Builder
	for _, r := range AllRules() {
		fmt.Fprintf(&b, "%-7s %-8s %s\n", r.ID, r.Severity, r.Title)
		fmt.Fprintf(&b, "         %s\n", r.Advice)
	}
	return b.String()
}

// FormatRulesJSON returns the rule catalog as indented JSON.
func FormatRulesJSON() ([]byte, error) {
	return json.MarshalIndent(AllRules(), "", "  ")
}

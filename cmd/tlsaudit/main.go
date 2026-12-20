// Command tlsaudit audits the TLS configuration of one endpoint.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Deelade/tlsaudit"
)

const version = "0.1.0"

const usageText = `tlsaudit - TLS endpoint security auditor

Usage:
  tlsaudit <host:port> [flags]
  tlsaudit rules [--format text|json]
  tlsaudit version

Scan flags:
  --format text|json     output format (default text)
  --min-severity LEVEL   exit 1 when a finding is at or above LEVEL:
                         low, medium, high or critical (default low)
  --timeout DURATION     connect and handshake timeout (default 3s)
  --sni NAME             server name for SNI and certificate checks (default: host)
  --http                 fetch the HTTPS response and check HSTS

The report always lists every finding. --min-severity only sets the exit code.

Exit codes:
  0  no findings, or no finding at or above --min-severity
  1  at least one finding at or above --min-severity
  2  usage error, or the endpoint could not be audited
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "tlsaudit %s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Fprint(stdout, usageText)
		return 0
	}
	return cmdScan(args, stdout, stderr)
}

var scanValueFlags = map[string]bool{
	"format":       true,
	"min-severity": true,
	"timeout":      true,
	"sni":          true,
}

// reorder moves flags before positional arguments so flags work on either
// side of the target address with the standard flag package.
func reorder(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if scanValueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, a)
		}
	}
	return append(flags, positional...)
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tlsaudit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or json")
	minSev := fs.String("min-severity", "low", "exit threshold: low, medium, high or critical")
	timeout := fs.Duration("timeout", tlsaudit.DefaultTimeout, "connect and handshake timeout")
	sni := fs.String("sni", "", "server name for SNI and certificate checks")
	withHTTP := fs.Bool("http", false, "fetch the HTTPS response and check HSTS")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: tlsaudit <host:port> [flags]\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(reorder(args)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "tlsaudit: exactly one target host:port is required")
		return 2
	}
	f := strings.ToLower(*format)
	if f != "text" && f != "json" {
		fmt.Fprintf(stderr, "tlsaudit: invalid --format %q (use text or json)\n", *format)
		return 2
	}
	sev := strings.ToLower(*minSev)
	if !tlsaudit.ValidSeverity(sev) {
		fmt.Fprintf(stderr, "tlsaudit: invalid --min-severity %q (use low, medium, high or critical)\n", *minSev)
		return 2
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "tlsaudit: --timeout must be greater than zero")
		return 2
	}
	rep, err := tlsaudit.Check(fs.Arg(0), tlsaudit.Options{
		Timeout:   *timeout,
		SNI:       *sni,
		CheckHSTS: *withHTTP,
	})
	if err != nil {
		fmt.Fprintln(stderr, "tlsaudit:", err)
		return 2
	}
	if f == "json" {
		data, err := tlsaudit.FormatJSON(rep)
		if err != nil {
			fmt.Fprintln(stderr, "tlsaudit:", err)
			return 2
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		fmt.Fprint(stdout, tlsaudit.FormatText(rep))
	}
	if tlsaudit.HasFindingAtOrAbove(rep.Findings, sev) {
		return 1
	}
	return 0
}

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	format := fs.String("format", "text", "output format: text or json")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: tlsaudit rules [--format text|json]\n")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "tlsaudit rules: unexpected arguments")
		return 2
	}
	switch strings.ToLower(*format) {
	case "text":
		fmt.Fprint(stdout, tlsaudit.FormatRulesText())
	case "json":
		data, err := tlsaudit.FormatRulesJSON()
		if err != nil {
			fmt.Fprintln(stderr, "tlsaudit rules:", err)
			return 2
		}
		fmt.Fprintln(stdout, string(data))
	default:
		fmt.Fprintf(stderr, "tlsaudit rules: invalid --format %q (use text or json)\n", *format)
		return 2
	}
	return 0
}

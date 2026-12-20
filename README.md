# tlsaudit

TLS endpoint security auditor in Go. Connect to one `host:port`, inspect the certificate chain, probe which protocol versions and weak cipher suites the server accepts, optionally check HSTS, and get findings with stable rule IDs, a risk score and a letter grade. Standard library only, no external modules.

## What it checks

1. **Main handshake** — connects with SNI and ALPN (`h2`, `http/1.1`) and records the negotiated version, cipher suite and ALPN protocol.
2. **Protocol versions** — opens one handshake per version (TLS 1.0, 1.1, 1.2, 1.3) with min and max pinned to that version.
3. **Weak cipher suites** — offers one weak suite at a time over TLS 1.0–1.2 and records which ones the server accepts.
4. **Certificate chain** — subject, issuer, DNS names, validity dates, days to expiry, lifetime, key type and size, signature algorithm, self-signed flag, trust result against the system roots (or a custom root pool).
5. **Hostname** — checks the leaf certificate against the SNI name, or the host when `--sni` is not given.
6. **HSTS** (only with `--http`) — makes one HTTPS request to `/` without following redirects and reads `Strict-Transport-Security`.

All job text is treated as data. Certificates are inspected with `InsecureSkipVerify` on purpose so the audit can see expired, self-signed or mismatched certificates instead of failing the handshake.

## Rules

| ID | Severity | Title |
| --- | --- | --- |
| TLS-001 | critical | TLS 1.0 enabled |
| TLS-002 | high | TLS 1.1 enabled |
| TLS-003 | critical | Certificate expired |
| TLS-004 | high | Certificate expires within 14 days |
| TLS-005 | medium | Certificate expires within 30 days |
| TLS-006 | high | Hostname mismatch |
| TLS-007 | high | Self-signed certificate |
| TLS-008 | medium | Unknown certificate authority |
| TLS-009 | high | Weak certificate signature algorithm (MD5 or SHA-1) |
| TLS-010 | high | Weak certificate key size (RSA < 2048 bits or ECDSA < 256 bits) |
| TLS-011 | high | Weak cipher suite offered (RC4, 3DES or CBC-SHA1) |
| TLS-012 | low | TLS 1.3 not supported |
| TLS-013 | low | Certificate lifetime longer than 825 days |
| TLS-014 | medium | HSTS header missing |
| TLS-015 | low | HSTS max-age too short (under 15552000 seconds) |

Rules TLS-014 and TLS-015 only run when the HTTPS request succeeded (`--http` and no request error). TLS-003 takes precedence over TLS-004, and TLS-004 over TLS-005. TLS-007 takes precedence over TLS-008 for self-signed certificates.

## Score and grade

The score starts at 100 and each finding subtracts a fixed penalty: critical 35, high 20, medium 10, low 3, with a floor of 0.

| Grade | Score |
| --- | --- |
| A | 95–100 |
| B | 85–94 |
| C | 70–84 |
| D | 55–69 |
| F | 0–54 |

The grade is a simple heuristic for sorting and tracking, not a compliance rating.

## Build

```sh
go build -o tlsaudit ./cmd/tlsaudit
```

Requires Go 1.22 or newer. Developed and tested with Go 1.27.5 on linux/amd64; CI targets Go 1.23 and 1.24.

## CLI usage

```
tlsaudit <host:port> [flags]
tlsaudit rules [--format text|json]
tlsaudit version
```

Scan flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--format text\|json` | `text` | Output format |
| `--min-severity low\|medium\|high\|critical` | `low` | Exit 1 when a finding is at or above this severity |
| `--timeout DURATION` | `3s` | Connect and handshake timeout for each probe |
| `--sni NAME` | host | Server name for SNI and certificate hostname checks |
| `--http` | off | Fetch `https://<target>/` and check HSTS |

Flags work before or after the target.

Exit codes: `0` no findings or no finding at or above `--min-severity`; `1` at least one finding at or above `--min-severity`; `2` usage error or the endpoint could not be audited (connection refused, timeout, bad target). The report always lists every finding; `--min-severity` only sets the exit code.

### Demo

`examples/demoserver` starts a local HTTPS server with a self-signed ECDSA P-256 certificate, TLS 1.2 and 1.3, AEAD-only cipher suites, and no HSTS header. Output below was captured from a real run against it (also saved in `examples/scan.txt` and `examples/scan.json`):

```
$ tlsaudit 127.0.0.1:18443 --sni localhost --http
tlsaudit report for 127.0.0.1:18443
  sni:          localhost
  scanned at:   2026-12-20T03:48:09Z
  connection:   TLS 1.3 / TLS_AES_128_GCM_SHA256
  versions:     TLS 1.0=no TLS 1.1=no TLS 1.2=yes TLS 1.3=yes
  weak ciphers: none
  hsts:         missing
  certificate 0: CN=localhost
    issuer:              CN=localhost
    valid:               2026-12-20T02:48:09Z to 2027-03-20T03:48:09Z (89 days left)
    key:                 ECDSA 256-bit, signature ECDSA-SHA256
    names:               localhost
    self-signed:         yes
    unknown authority:   no
  score:        70/100 (C)
  findings (2):
    [high] TLS-007 Self-signed certificate
      Certificate "CN=localhost" is self-signed (subject equals issuer).
      fix: Replace the certificate with one issued by a trusted CA.
    [medium] TLS-014 HSTS header missing
      HTTPS response has no Strict-Transport-Security header.
      fix: Send Strict-Transport-Security with max-age of at least 15552000 seconds.
$ echo $?
1
```

Exit codes from the same demo server:

```
$ tlsaudit 127.0.0.1:18443 --sni localhost --min-severity critical > /dev/null
$ echo $?
0
$ tlsaudit rules | grep -c '^TLS-'
15
$ tlsaudit version
tlsaudit 0.1.0
```

`examples/scan.json` holds the JSON output of the same scan with `--http`, and `examples/rules.txt` holds `tlsaudit rules`.

## Library example

```go
package main

import (
	"fmt"
	"time"

	"github.com/Deelade/tlsaudit"
)

func main() {
	rep, err := tlsaudit.Check("example.com:443", tlsaudit.Options{
		Timeout:   3 * time.Second,
		CheckHSTS: true,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println(rep.Score, rep.Grade, rep.Connection.Version)
	for _, f := range rep.Findings {
		fmt.Println(f.Severity, f.RuleID, f.Title)
	}
	fmt.Print(tlsaudit.FormatText(rep))
}
```

Key functions and types: `Check`, `Options`, `Evaluate`, `ScoreFindings`, `HasFindingAtOrAbove`, `AllRules`, `RuleByID`, `FormatText`, `FormatJSON`, `FormatRulesText`, `FormatRulesJSON`, `WeakCipherCandidates`.

## Tests

```sh
go vet ./...
go build ./...
go test -race ./...
```

115 test functions (125 runs including table-driven subtests). Tests use local in-process TLS servers only: they never touch the internet. Statement coverage: 96.0% for the `tlsaudit` package and 93.4% for `cmd/tlsaudit`.

The test servers cover: clean TLS 1.2/1.3 server with a trusted test CA, TLS 1.0-only and TLS 1.1-only servers, TLS 1.2-only server, expired certificate, certificate expiring in 10 and 25 days, hostname mismatch, self-signed certificate, unknown CA, SHA-1 RSA and ECDSA signatures, RSA 1024-bit key, server that accepts only a CBC-SHA1 suite, 1800-day certificate, HSTS missing / short / strong / not checked, SNI forwarding, IP SAN certificates, ALPN, invalid targets, unreachable port and a silent TCP server (timeout), plus every rule's positive and negative cases and all CLI exit codes.

## Limitations

- **RC4 and 3DES probing is limited by Go.** `crypto/tls` still lists RC4 and 3DES suites in `InsecureCipherSuites`, but current Go releases refuse to negotiate them, so a server that accepts them cannot be detected by this client. CBC-SHA1 suites are probed and detected. The tool documents this rather than claiming coverage it does not have.
- **TLS 1.3 cipher suites are fixed by the protocol** and cannot be chosen by the client; the cipher probe covers TLS 1.0–1.2 only.
- **Trust uses the local root store** unless `Options.RootCAs` is set. A certificate that fails verification only because it is expired or not yet valid is re-checked at the middle of its validity window so it is not reported as an unknown authority; other chain errors (incomplete chain, SHA-1 signature, unknown root) are reported as TLS-008.
- **HSTS is only checked with `--http`**, one request to `/`, redirects not followed. `includeSubDomains` and `preload` are not evaluated; only `max-age` is parsed. A missing header or short max-age is a finding, a failed HTTPS request is recorded in `hsts.error` and does not raise an HSTS finding.
- **The scan opens many connections** (one main handshake, four version probes, one per weak cipher candidate, plus one HTTPS request with `--http`). Servers that rate-limit or log handshakes will see several from the same client.
- **SNI is not sent for IP-literal targets** (Go and RFC 6066 behaviour); the IP is still checked against IP SANs in the certificate.
- **No OCSP, CRL, certificate transparency or client-certificate checks.** Certificate revocation is not tested.
- **Not a port scanner or a full assessment tool.** It audits one TLS endpoint; use it with authorization.

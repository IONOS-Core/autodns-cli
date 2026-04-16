# autodns-cli

Go CLI for the InternetX AutoDNS JSON API.

## Build

```
make build          # cross-compile darwin-arm64 + linux-amd64
make clean          # remove bin/
```

Go binary is at the project root (`main.go`). Uses `/opt/homebrew/bin/go` on this machine.

## Project layout

- `cmd/` — Cobra commands (root, ds, ds_add, ds_remove, ds_clear, delegation, delegation_update)
- `internal/api/` — AutoDNS HTTP client, request/response types
- `internal/config/` — Config file (~/.autodns-cli.yaml) + env var loading
- `internal/dns/` — DNS pre-flight verification (DNSKEY check, delegation check, DS TTL)
- `internal/output/` — Human-readable vs JSON output formatting

## Key design decisions

- Pre-flight DNS verification runs **before** API calls (not after). `--no-verify` to skip.
- AutoDNS API accepts DNSKEY-style data (algorithm, flags, protocol, publicKey), not raw DS records.
- `ds add` preserves existing keys for rollover support. `ds remove` refuses to remove the last key.
- Delegation verification: CNAME check on NS names, SOA+AA check on all resolved IPs, IPv6 failures are warnings only.
- No viper dependency — config uses a minimal YAML parser for 4 fields.
- Module path: `github.com/ionos-core/autodns-cli`

## Testing

No test suite yet. Smoke test via:
```
./bin/autodns-cli-darwin-arm64 --help
./bin/autodns-cli-darwin-arm64 ds add example.com --algorithm 99 --flags 257 --public-key "dGVzdA=="  # should fail validation
```

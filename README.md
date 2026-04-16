# autodns-cli

CLI tool for the [InternetX AutoDNS](https://www.internetx.com/en/domains/autodns/) JSON API, focused on DNSSEC delegation signer management and zone delegation changes.

## Features

- **DNSSEC management**: Add, remove, and clear DNSKEY material at the registry
- **Key rollover support**: Preserves existing keys when adding new ones, reports TTL-based wait times
- **Zone delegation**: Update nameserver delegation at the TLD/registry level
- **Pre-flight DNS verification**: Validates DNS state before making changes (disable with `--no-verify`)
  - Verifies zones are signed with provided key material before DS upload
  - Checks nameservers serve zones authoritatively before delegation changes
  - Detects CNAME nameservers, validates all A/AAAA addresses, warns on IPv6 issues

## Installation

### From source

```bash
git clone https://github.com/ionos-core/autodns-cli.git
cd autodns-cli
make build
```

Binaries are written to `bin/`:
- `bin/autodns-cli-darwin-arm64` (macOS Apple Silicon)
- `bin/autodns-cli-linux-amd64` (Linux x86_64)

### From releases

Download pre-built binaries from the [releases page](https://github.com/ionos-core/autodns-cli/releases).

## Configuration

### Config file

Create `~/.autodns-cli.yaml`:

```yaml
username: "your-username"
password: "your-password"
context: 4
url: "https://api.autodns.com/v1"
```

### Environment variables

Environment variables take precedence over the config file:

| Variable | Description |
|----------|-------------|
| `AUTODNS_USER` | API username |
| `AUTODNS_PASSWORD` | API password |
| `AUTODNS_CONTEXT` | Account context (integer) |
| `AUTODNS_URL` | API base URL (default: `https://api.autodns.com/v1`) |

## Usage

### DNSSEC — Add key material

```bash
autodns-cli ds add example.com \
  --algorithm 13 \
  --flags 257 \
  --protocol 3 \
  --public-key "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ=="
```

Pre-flight verification queries the zone's authoritative nameservers to confirm the DNSKEY is present before uploading to the registry.

### DNSSEC — Key rollover

1. Add the new key (existing keys are preserved):
   ```bash
   autodns-cli ds add example.com --algorithm 13 --flags 257 --public-key "NEW_KEY..."
   ```
   The CLI reports the existing DS TTL and how long to wait.

2. Wait for the reported TTL to expire.

3. Remove the old key:
   ```bash
   autodns-cli ds remove example.com --algorithm 13 --flags 257 --public-key "OLD_KEY..."
   ```

### DNSSEC — Remove all

```bash
autodns-cli ds clear example.com
```

### Delegation — Update nameservers

```bash
autodns-cli delegation update example.com \
  --ns ns1.newprovider.com \
  --ns ns2.newprovider.com
```

Glue records (required when nameservers are under the delegated zone) can be
provided inline with the hostname:

```bash
autodns-cli delegation update example.com \
  --ns "ns1.example.com 192.0.2.1 2001:db8::1" \
  --ns "ns2.example.com 192.0.2.2 2001:db8::2"
```

Pre-flight verification checks each nameserver:
- Rejects CNAME nameservers
- Resolves all A and AAAA records
- Sends SOA queries to every IP to confirm authoritative answers
- Warns on missing or unreachable IPv6
- Verifies in-zone NS records match the command-line NS set

### Common flags

| Flag | Description |
|------|-------------|
| `--no-verify` | Skip DNS pre-flight verification |
| `-J`, `--json` | Output in JSON format |
| `--debug` | Output full HTTP request and response to stderr |
| `-v`, `--version` | Show version |

## API

This tool uses the [AutoDNS Domain Robot API](https://github.com/InterNetX/domainrobot-api). The DNSSEC endpoints accept DNSKEY-style data (algorithm, flags, protocol, public key) — the registry derives DS records from the submitted material.

## License

[MIT](LICENSE)

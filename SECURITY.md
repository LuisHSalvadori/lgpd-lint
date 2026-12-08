# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.x` | Yes |
| `< 1.0.0` | No — please upgrade to the latest release |

## Reporting a Vulnerability

If you discover a security vulnerability in `lgpd-lint` (including cryptography issues in `seal`/`unseal`, PII leakage in reports, or scanner bypasses), please report it responsibly instead of opening a public issue:

- **GitHub Security Advisories (private disclosure):** https://github.com/LuisHSalvadori/lgpd-lint/security/advisories/new

Please include a clear description and minimal reproduction steps. You can expect an initial response within 72 hours.

## Security Design Principles
- **100% offline:** `lgpd-lint` never makes network requests or sends scanned files/PII to external services.
- **Zero external dependencies:** Pure Go standard library (`go.mod` has no third-party dependencies), eliminating transitive supply-chain risk.
- **Authenticated encryption (`seal`/`unseal`):** Uses AES-256-GCM with **key-bound AAD** (`ENC[AES256_GCM,v2,...]`) to prevent ciphertext swapping between `.env` keys, PBKDF2-HMAC-SHA256 (600,000 iterations, OWASP), fresh random salts/nonces per value, pre-KDF payload validation, and memory clearing (`clear()`).
- **Zero-PII outputs & baselines:** Reports (`text`, `json`, `sarif`) redact matched values (`RedactPreview`, `RedactLogSnippet`, `RedactSinkSnippet`) and sanitize ANSI/control chars; `.lgpd-baseline.json` stores only SHA-256 hashes; CSV exports neutralize Formula Injection.
- **Filesystem hardening:** Refuses symlinks, FIFOs, sockets, and devices (`os.Lstat` + `IsRegular`), enforces file size caps, confines MCP file tools to the workspace root (`--root`), and writes output files atomically (`0o600` for secrets/masked files; `0o644` for redacted reports, baselines, and DPO/ROPA inventories).

For the full threat model and architectural rationale, see [ARCHITECTURE.md](ARCHITECTURE.md).

## License & No-Liability Disclaimer

`lgpd-lint` is free, open-source software licensed under the [MIT License](LICENSE). It is provided **"AS IS"**, without warranty of any kind, express or implied. The authors and contributors are not liable for any claim, damages, regulatory fines, or compliance outcomes resulting from the use or inability to use this software. It does not constitute legal advice or replace a Data Protection Officer (DPO).

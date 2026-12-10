---
name: lgpd-lint
description: 100% offline Brazilian PII & LGPD static scanner (16 rules LGPD001–LGPD016), DPO/ROPA (Art. 37) & RIPD (Art. 38) schema inventory generator, data anonymizer, and AES-256-GCM .env vault (pure Go CLI + GitHub Action). Detects CPF, numeric/2026 alphanumeric CNPJ, CNH, CNS/SUS health data, PIS/PASEP, Título de Eleitor, credit/debit cards, BR IBAN/bank accounts, emails, BR phones, Pix, 18+ payment gateways, WhatsApp/messaging tokens, PEM/.pfx A1 certs, sensitive logs, and PII sent to AI/LLM SDKs or Sentry/Datadog. Supports --staged, --diff, zero-PII SHA-256 baselines, SARIF 2.1.0, and masking CSV/JSON/SQL/logs. Use for LGPD/ANPD compliance audits, ROPA mapping, pre-commit privacy checks, sanitizing customer data before AI analysis, or sealing .env secrets.
---

# lgpd-lint — Brazilian PII, LGPD, ROPA & Privacy Skill (100% Offline)

Use the `lgpd-lint` CLI to detect and mitigate Brazilian personal data (PII), payment/messaging token exposures, and external AI/telemetry PII leaks without sending any data off-machine.

## Quick Install (if `lgpd-lint` is not in PATH)

- **Pre-built binaries (no Go required):** Download Windows (`.exe`), Linux, or macOS archives + `checksums.txt` from https://github.com/LuisHSalvadori/lgpd-lint/releases/latest
- **Via Go:**
```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
```
- **Native MCP Server:** Run `lgpd-lint mcp` (stdio JSON-RPC 2.0 exposing `lgpd_scan`, `lgpd_inventory`, `lgpd_mask_text`, `lgpd_rules`).
- **Pre-commit:** Add `repo: https://github.com/LuisHSalvadori/lgpd-lint` (`id: lgpd-lint`) to `.pre-commit-config.yaml`.

## Exit Codes (Important for Automation)
- `0`: Clean scan or command succeeded.
- `1`: Findings detected at or above `--fail-on` severity threshold (not a crash).
- `2`: Invalid flags, Git error, or file I/O error.

## Agent Guardrails
- **Never** pass secrets via `--passphrase` on the command line (use `LGPD_LINT_KEY` or `--passphrase-stdin`).
- Always run `lgpd-lint mask` on customer `.csv`, `.json`, `.sql`, or `.log` files **before** reading or sharing them in LLM prompts or staging environments.

## When & How to Use

### 1. Audit repositories, staged changes, or PR diffs
```bash
lgpd-lint scan .
lgpd-lint scan . --staged --fail-on high
lgpd-lint scan . --diff origin/main --baseline .lgpd-baseline.json --fail-on high
lgpd-lint scan . --write-baseline .lgpd-baseline.json
```
- Structured JSON: `lgpd-lint scan . --format json`
- GitHub Code Scanning (SARIF 2.1.0): `lgpd-lint scan . --format sarif --out lgpd.sarif --fail-on high`
- Disable specific heuristics if needed: `--no-logs`, `--no-sinks`, `--min-severity medium`
- Suppress intentional false positives: add `lgpd-lint:ignore` on a line, or configure `.lgpdignore` (UTF-8, `**`, `dir/`, `/root`, `!negation`).

### 2. Generate a DPO / ROPA (Art. 37), RIPD (Art. 38) & External Trackers (Art. 33) Inventory
Parses SQL DDL, Prisma, Go structs (AST), TypeScript, Python, Java/Kotlin (JPA/Hibernate), C# (EF Core), PHP (Laravel/Doctrine), COBOL Copybooks (`.cpy`/`.cbl`/`.cob`), and 22 frontend analytics/ads/replay/CRM trackers offline:
```bash
lgpd-lint inventory . --format markdown --out ROPA.md
lgpd-lint inventory . --format json --min-risk medio --out ropa.json
lgpd-lint inventory . --format csv --out ropa.csv
```

### 3. Mask Brazilian PII & Tokens before analyzing or sharing files
```bash
lgpd-lint mask input.csv --out input_safe.csv
lgpd-lint mask --in-place logs.txt
```

### 4. Encrypt selective `.env` variables (AES-256-GCM + Key-Bound AAD v2)
```bash
# Interactive hidden terminal prompt (recommended for humans):
lgpd-lint seal .env --keys DB_PASSWORD,API_KEY --out .env.sealed

# Environment variable or stdin (for CI / scripts):
LGPD_LINT_KEY="<master-key>" lgpd-lint seal .env --keys DB_PASSWORD --out .env.sealed
LGPD_LINT_KEY="<master-key>" lgpd-lint unseal .env.sealed --out .env
```

## Built-in Rules (`LGPD001`–`LGPD016`)
- `LGPD001` (HIGH): Valid Brazilian CPF (modulo-11)
- `LGPD002` (MEDIUM): Valid Brazilian CNPJ — numeric & 2026 alphanumeric (IN RFB nº 2.229/2024)
- `LGPD003` (CRITICAL): Valid credit/debit card (IIN/BIN + Luhn)
- `LGPD004` (LOW): Personal email address exposed
- `LGPD005` (LOW): Brazilian phone number exposed
- `LGPD006` (HIGH): Sensitive data logging (single-line & multi-line)
- `LGPD007` (HIGH): Valid Brazilian CNH (SENATRAN check digits in context)
- `LGPD008` (MEDIUM): Pix EMV Copia-e-Cola payload or Pix EVP UUID key
- `LGPD009` (CRITICAL): Payment gateway token (Stripe, Mercado Pago, Asaas, Pagar.me, PayPal, NuPay, Efí, AbacatePay, PagBank, OpenPix, Square, Adyen, Braintree, Stone, Cielo, Rede, Hotmart, Kiwify)
- `LGPD010` (CRITICAL): Valid Brazilian CNS / Cartão SUS (sensitive health data, Art. 5º II)
- `LGPD011` (HIGH): Valid PIS / PASEP / NIS / NIT
- `LGPD012` (HIGH): Valid Brazilian Título de Eleitor (TSE checksum)
- `LGPD013` (HIGH): Valid Brazilian IBAN (Mod-97) & bank agency + account
- `LGPD014` (CRITICAL): Messaging/email API token (WhatsApp/Meta, Z-API, Evolution API, SendGrid, Resend, Twilio, Telegram)
- `LGPD015` (CRITICAL): PEM/PGP private keys & ICP-Brasil A1 certificates (`.pfx`/`.p12`)
- `LGPD016` (HIGH): Sensitive data sent to external AI/LLM SDKs (OpenAI, Anthropic, Gemini, LangChain) or observability/error trackers (Sentry, Datadog, Bugsnag, NewRelic)

> **Deep dive:** See [ARCHITECTURE.md](../../ARCHITECTURE.md). Free MIT open-source technical tool provided "AS IS" with no warranty or liability; does not replace legal counsel or a DPO.

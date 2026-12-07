---
name: lgpd-lint
description: 100% offline Brazilian PII & LGPD static scanner, data anonymizer, and AES-256-GCM .env vault (Go CLI + GitHub Action). Detects CPF, CNPJ, CNH, credit cards, emails, BR phones, Pix keys/payloads, Mercado Pago/Asaas/Pagar.me tokens, and sensitive logs; masks PII in CSV/JSON/SQL/logs before sharing with AI or tests; encrypts selective .env variables. Use for LGPD compliance checks, ANPD readiness, pre-commit privacy audits, sanitizing Brazilian customer data, or sealing .env secrets.
---

# lgpd-lint — Brazilian PII, LGPD & Privacy Skill (100% Offline)

Use the `lgpd-lint` CLI to detect and mitigate Brazilian personal data (PII) and payment gateway token exposures without sending any data to external services.

## Quick Install (if `lgpd-lint` is not in PATH)

```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
```

## When & How to Use

### 1. Audit repositories or files before commit / PR
```bash
lgpd-lint scan .
```
- Structured JSON output: `lgpd-lint scan . --format json`
- GitHub Code Scanning (SARIF 2.1.0): `lgpd-lint scan . --format sarif --out lgpd.sarif --fail-on high`
- Filter severity: `lgpd-lint scan . --min-severity medium --fail-on high`
- Suppress intentional false positives: add `lgpd-lint:ignore` on a line, or configure `.lgpdignore` (supports UTF-8, `**`, `dir/`, `/root`, and `!negation`).

### 2. Mask Brazilian PII before analyzing or sharing files with AI / staging
Whenever a `.csv`, `.json`, `.sql`, or `.log` file contains real customer data (CPF, CNPJ, CNH, credit cards, emails, BR phones, Pix, BR gateway tokens), mask it first:
```bash
lgpd-lint mask input.csv --out input_safe.csv
```

### 3. Encrypt selective `.env` variables (AES-256-GCM + key-bound AAD)
Protect specific secret values while keeping variable names and comments readable in Git:
```bash
# Interactive hidden terminal prompt (recommended for humans):
lgpd-lint seal .env --keys DB_PASSWORD,API_KEY --out .env.sealed

# Environment variable or stdin (for CI / scripts):
LGPD_LINT_KEY="<master-key>" lgpd-lint seal .env --keys DB_PASSWORD --out .env.sealed
LGPD_LINT_KEY="<master-key>" lgpd-lint unseal .env.sealed --out .env
```

## Built-in Rules (LGPD Law No. 13.709/2018, IN RFB 2.229/2024 & ANPD Resolution No. 15/2024)
- `LGPD001` (HIGH): Valid Brazilian CPF (modulo-11 check digits)
- `LGPD002` (MEDIUM): Valid Brazilian CNPJ — numeric & 2026 alphanumeric
- `LGPD003` (CRITICAL): Valid credit/debit card number (IIN/BIN + Luhn)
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
- `LGPD015` (CRITICAL): PEM private keys & ICP-Brasil A1 certificates (`.pfx`/`.p12`)
- `LGPD016` (HIGH): Sensitive data sent to external AI/LLM SDKs (OpenAI, Anthropic, Gemini, LangChain) or observability/error trackers (Sentry, Datadog, Bugsnag, NewRelic)

### 4. Generate a DPO / ROPA (Art. 37) & RIPD (Art. 38) Data Inventory
```bash
lgpd-lint inventory . --format markdown --out ROPA.md
```

> **Disclaimer:** Free MIT open-source technical tool provided "AS IS" with no warranty or liability. Does not replace legal counsel or a DPO.

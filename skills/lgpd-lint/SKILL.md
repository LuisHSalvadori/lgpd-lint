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

## Built-in Rules (LGPD Law No. 13.709/2018 & ANPD Resolution No. 15/2024)
- `LGPD001` (HIGH): Valid Brazilian CPF (modulo-11 check digits)
- `LGPD002` (MEDIUM): Valid Brazilian CNPJ (official check digits)
- `LGPD003` (CRITICAL): Valid credit card number (Luhn checksum)
- `LGPD004` (LOW): Personal email address exposed
- `LGPD005` (LOW): Brazilian phone number exposed
- `LGPD006` (HIGH): Sensitive data logging (single-line & multi-line)
- `LGPD007` (HIGH): Valid Brazilian CNH (SENATRAN check digits in context)
- `LGPD008` (MEDIUM): Pix EMV Copia-e-Cola payload or Pix EVP UUID key
- `LGPD009` (CRITICAL): Brazilian payment gateway token (Mercado Pago, Asaas, Pagar.me)

> **Disclaimer:** Free MIT open-source technical tool provided "AS IS" with no warranty or liability. Does not replace legal counsel or a DPO.

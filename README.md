# lgpd-lint

> 🇧🇷 **[Leia em Português](README.pt-BR.md)**

Fast, **100% offline** Brazilian PII & LGPD static scanner, data masker, and selective `.env` vault — written in **pure Go with zero external dependencies**.

[![CI](https://github.com/LuisHSalvadori/lgpd-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/LuisHSalvadori/lgpd-lint/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-LGPD%20Lint-blue?logo=github)](https://github.com/marketplace/actions/lgpd-lint)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

- **Single-binary CLI** (Windows, Linux, macOS) — zero runtime dependencies, zero third-party supply-chain risk.
- **GitHub Action ready** with native **SARIF 2.1.0** export for GitHub Code Scanning.
- **AI Agent Skill included** (`skills/lgpd-lint/SKILL.md`) for Antigravity, Claude Code, Cursor, Gemini CLI, and Codex.

---

## Features

### 1. `scan` — Detect LGPD & Brazilian PII risks in code, logs, and data files
Recursively scans repositories (skipping `.git`, `node_modules`, binaries, and `.lgpdignore` patterns) using **real mathematical check-digit validation** to minimize false positives:

| Rule | Severity | What it detects |
| :--- | :--- | :--- |
| `LGPD001` | `HIGH` | Valid Brazilian **CPF** (modulo-11 check digits) |
| `LGPD002` | `MEDIUM` | Valid Brazilian **CNPJ** (official check digits) |
| `LGPD003` | `CRITICAL` | Valid **credit card** number (Luhn checksum) |
| `LGPD004` | `LOW` | Exposed personal **e-mail** (skips `example.com` and `noreply`) |
| `LGPD005` | `LOW` | Exposed **Brazilian phone number** (valid DDD) |
| `LGPD006` | `HIGH` | **Sensitive data logging** (single-line & multi-line `console.log`, `print`, `fmt.Print`, `logger.*`, etc.) |
| `LGPD007` | `HIGH` | Valid Brazilian **CNH** (SENATRAN check digits in driver-license context) |
| `LGPD008` | `MEDIUM` | **Pix** EMV Copia-e-Cola payloads & random EVP (UUID) keys in Pix context |
| `LGPD009` | `CRITICAL` | Exposed **Brazilian payment gateway API tokens** (Mercado Pago, Asaas, Pagar.me) |

```bash
# Scan the current repository
lgpd-lint scan .

# Export JSON
lgpd-lint scan . --format json

# Export SARIF 2.1.0 for GitHub Code Scanning
lgpd-lint scan . --format sarif --out lgpd.sarif --fail-on high
```

#### Ignoring intentional false positives
- **Inline:** add `lgpd-lint:ignore` in a comment on the line.
- **Project-wide:** create a `.lgpdignore` file at the repository root supporting globs, recursive `**`, directory rules (`fixtures/`), and negation (`!important.csv`):
  ```gitignore
  # Ignore test files and fixture directories
  *_test.go
  **/testdata/**
  !testdata/must_check.csv
  ```

---

### 2. `mask` — Anonymize Brazilian PII in `.csv`, `.json`, `.sql`, and `.log`
Safely redact production dumps before using them in staging/testing or sharing logs with AI assistants:

```bash
lgpd-lint mask clients.csv --out clients_safe.csv
```

Example:
```json
// Before
{"name":"João","cpf":"529.982.247-25","email":"joao.silva@gmail.com","phone":"(11) 98765-4321"}

// After
{"name":"João","cpf":"***.***.***-**","email":"j***@gmail.com","phone":"(**) *****-4321"}
```

---

### 3. `seal` / `unseal` — Selective `.env` encryption (AES-256-GCM + AAD)
Encrypts only selected **values** inside `.env` files while keeping variable names, `export` prefixes, and comments readable in Git. Uses **AES-256-GCM** with **key-bound AAD** (preventing ciphertext swapping between keys) + **PBKDF2-HMAC-SHA256** (600,000 iterations, random 16-byte salt and 12-byte nonce per value):

```bash
# Interactive hidden passphrase prompt (no shell history leak)
lgpd-lint seal .env --keys DB_PASSWORD,API_KEY --out .env.sealed

# Or via environment variable / stdin for CI and scripts
LGPD_LINT_KEY="your-master-key" lgpd-lint seal .env --keys DB_PASSWORD --out .env.sealed
echo "your-master-key" | lgpd-lint unseal .env.sealed --passphrase-stdin --out .env
```

---

## Installation

### Via Go
```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
```

### Build from source
```bash
git clone https://github.com/LuisHSalvadori/lgpd-lint.git
cd lgpd-lint
go build -o lgpd-lint ./cmd/lgpd-lint
```

---

## GitHub Action Usage

### Basic PR Check
Add `.github/workflows/lgpd.yml`:

```yaml
name: LGPD Lint

on: [push, pull_request]

jobs:
  lgpd-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run lgpd-lint
        uses: LuisHSalvadori/lgpd-lint@v1
        with:
          path: "."
          fail-on: "high"
```

### GitHub Code Scanning (SARIF 2.1.0 Upload)
```yaml
name: LGPD Code Scanning

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  lgpd-sarif:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run lgpd-lint (SARIF)
        uses: LuisHSalvadori/lgpd-lint@v1
        with:
          path: "."
          format: "sarif"
          out: "lgpd.sarif"
          fail-on: "high"

      - name: Upload SARIF to GitHub Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: "lgpd.sarif"
```

### Action Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `path` | `"."` | Directory or file path to scan |
| `format` | `"text"` | Output format: `text`, `json`, or `sarif` |
| `out` | `""` | Optional file path to save the report (e.g., `lgpd.sarif`) |
| `min-severity` | `"low"` | Minimum severity reported: `low`, `medium`, `high`, `critical` |
| `fail-on` | `"high"` | Minimum severity to fail the workflow (`none` to warn only) |
| `no-logs` | `"false"` | Disable sensitive logging detection (`LGPD006`) |

---

## AI Agent Skill

[`skills/lgpd-lint/SKILL.md`](skills/lgpd-lint/SKILL.md) follows the open Agent Skills format so AI coding assistants can automatically run `lgpd-lint scan` before commits, `lgpd-lint mask` before inspecting customer logs/CSVs, and `lgpd-lint seal` to protect `.env` secrets.

---

## Regulatory Alignment, Free License & No-Liability Disclaimer

Rule metadata references **LGPD (Law No. 13.709/2018 — Art. 5º I/II, Art. 6º III, Art. 46)** and **ANPD Resolution CD/ANPD No. 15/2024 (RCIS)** on security incident criteria.

`lgpd-lint` is **100% free, open-source software** licensed under the [MIT License](LICENSE). It is provided **"AS IS"**, without warranty of any kind, express or implied. The authors and contributors accept **no liability** for any claims, damages, regulatory penalties, or compliance outcomes resulting from its use. It is a technical security aid and does **not** replace legal counsel, formal compliance audits, or a Data Protection Officer (DPO).

For vulnerability disclosures, see [SECURITY.md](SECURITY.md). For AI agents and LLM indexing, see [llms.txt](llms.txt).

## License

MIT — see [LICENSE](LICENSE).

# lgpd-lint

> 🇧🇷 **[Leia em Português](README.pt-BR.md)**

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-luishsalvadori-lgpd-lint-0f53b398/badge.svg)](https://www.tensorblock.co/mcp/servers/github-luishsalvadori-lgpd-lint-0f53b398)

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
| `LGPD002` | `MEDIUM` | Valid Brazilian **CNPJ** — numeric & **2026 alphanumeric** (IN RFB nº 2.229/2024) |
| `LGPD003` | `CRITICAL` | Valid **credit or debit card** number (IIN/BIN + Luhn checksum) |
| `LGPD004` | `LOW` | Exposed personal **e-mail** (skips `example.com`, `noreply`, and institutional/DPO role mailboxes such as `contato@`, `dpo@`, `privacidade@` per Art. 5º I & Art. 41 § 1º) |
| `LGPD005` | `LOW` | Exposed **Brazilian phone number** (valid DDD) |
| `LGPD006` | `HIGH` | **Sensitive data logging** (single-line & multi-line `console.log`, `print`, `fmt.Print`, `logger.*`, etc.) |
| `LGPD007` | `HIGH` | Valid Brazilian **CNH** (SENATRAN check digits in driver-license context) |
| `LGPD008` | `MEDIUM` | **Pix** EMV Copia-e-Cola payloads & random EVP (UUID) keys in Pix context |
| `LGPD009` | `CRITICAL` | Exposed **payment gateway API tokens** (Stripe, Mercado Pago, Asaas, Pagar.me, PayPal, NuPay, Efí, AbacatePay, PagBank, OpenPix, Square, Adyen, Braintree, Stone, Cielo, Rede, Hotmart, Kiwify) |
| `LGPD010` | `CRITICAL` | Valid Brazilian **CNS / Cartão SUS** (15 digits, DATASUS checksum — sensitive health data, Art. 5º II) |
| `LGPD011` | `HIGH` | Valid **PIS / PASEP / NIS / NIT** (11 digits, official checksum) |
| `LGPD012` | `HIGH` | Valid Brazilian **Título de Eleitor** (12 digits, TSE checksum & UF validation) |
| `LGPD013` | `HIGH` | Valid **Brazilian IBAN** (29 chars, Mod-97) & structured **bank agency + account** pairs |
| `LGPD014` | `CRITICAL` | Exposed **messaging & email API tokens** (WhatsApp/Meta Cloud API, Z-API, Evolution API, SendGrid, Resend, Twilio, Telegram Bot) |
| `LGPD015` | `CRITICAL` | Exposed **PEM/PGP private keys** & **ICP-Brasil A1 digital certificates** (`.pfx` / `.p12`) |
| `LGPD016` | `HIGH` | **External AI / Observability PII Sinks** (OpenAI, Anthropic, Gemini, LangChain, Sentry, Datadog, Bugsnag, NewRelic — Res. ANPD nº 19/2024) |

```bash
# Scan the current repository
lgpd-lint scan .

# Scan only Git staged files (great for pre-commit) or a PR diff
lgpd-lint scan . --staged --fail-on high
lgpd-lint scan . --diff origin/main --fail-on high

# Freeze legacy findings in a zero-PII SHA-256 baseline and fail only on NEW leaks
lgpd-lint scan . --write-baseline .lgpd-baseline.json
lgpd-lint scan . --baseline .lgpd-baseline.json --fail-on high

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

### 2. `inventory` — DPO / ROPA (Art. 37), RIPD Triage (Art. 38) & External Trackers (Art. 33)
Parses **SQL DDL (`CREATE TABLE` / `ALTER TABLE`)**, **Prisma**, **Go structs (AST)**, **TypeScript interfaces/classes**, **Python models (Django/SQLAlchemy/Pydantic)**, **Java/Kotlin (JPA/Hibernate/records)**, **C# (EF Core/records)**, **PHP (Laravel Eloquent/migrations/Doctrine)**, **COBOL Copybooks (`.cpy`/`.cbl`/`.cob`)**, and **frontend/web external trackers** (including `.html`, `.js/.ts/.jsx/.tsx`, `.vue`, `.svelte`, `.astro`, `.php`/`.blade.php`, `.cshtml`, `.erb` — GA4/gtag, GTM, AdSense, Meta/TikTok/LinkedIn pixels, Hotjar, Clarity, Mixpanel, Amplitude, PostHog, Segment, Sentry, Datadog RUM, Cloudflare Web Analytics, Plausible/Umami/Vercel, Intercom/HubSpot/RD Station/Crisp) 100% offline to build a ready-to-use personal data & international transfer inventory for DPOs and compliance teams:

```bash
# Generate a Markdown ROPA & RIPD triage report
lgpd-lint inventory . --format markdown --out ROPA.md

# Or export structured JSON / CSV (with CSV formula-injection protection)
lgpd-lint inventory . --format json --out ropa.json
lgpd-lint inventory . --format csv --out ropa.csv
```

---

### 3. `mask` — Anonymize Brazilian PII in `.csv`, `.json`, `.sql`, and `.log`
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

### 4. `seal` / `unseal` — Selective `.env` encryption (AES-256-GCM + AAD)
Encrypts only selected **values** inside `.env` files while keeping variable names, `export` prefixes, and comments readable in Git. Uses **AES-256-GCM** with **key-bound AAD** (preventing ciphertext swapping between keys) + **PBKDF2-HMAC-SHA256** (600,000 iterations, random 16-byte salt and 12-byte nonce per value):

```bash
# Interactive hidden passphrase prompt (no shell history leak)
lgpd-lint seal .env --keys DB_PASSWORD,API_KEY --out .env.sealed

# Or via environment variable / stdin for CI and scripts
LGPD_LINT_KEY="your-master-key" lgpd-lint seal .env --keys DB_PASSWORD --out .env.sealed
echo "your-master-key" | lgpd-lint unseal .env.sealed --passphrase-stdin --out .env
```

---

## Architecture & Security Design

`lgpd-lint` is engineered for **high signal-to-noise** and **minimal attack surface**:
- **Zero third-party dependencies:** Pure Go 1.24 stdlib (`CGO_ENABLED=0` static binary in `FROM scratch`), eliminating transitive supply-chain risk.
- **Six-layer anti-false-positive pipeline:** Official check digits, IIN/BIN card filtering, span-coverage precedence (no double-counting), local proximity windows with non-digit barriers, Unicode word boundaries (`órgão`/`lápis`), and benign token / lockfile filtering.
- **Defense-in-depth cryptography:** `ENC[AES256_GCM,v2,...]` binds every `.env` ciphertext to its variable name via **key-bound AAD** (preventing ciphertext swapping), derives keys with **PBKDF2-HMAC-SHA256 (600,000 iterations, OWASP)**, uses fresh random salts/nonces, and clears key buffers from memory.
- **Zero-PII outputs & hardened I/O:** Reports redact matched values and strip ANSI escapes; `.lgpd-baseline.json` stores only SHA-256 hashes; CSV exports block Formula Injection; symlinks/FIFOs are refused; files are written atomically with `0o600`.
- **Exit codes:** `0` (clean / success), `1` (findings `>= --fail-on`), `2` (invalid flags / Git / I/O error). Run `lgpd-lint rules` to inspect all 16 rules.

> **Deep dive:** See [ARCHITECTURE.md](ARCHITECTURE.md) (Mermaid diagram, ADRs, Threat Model) and [SECURITY.md](SECURITY.md).

---

## Installation

### Pre-built Binaries (No Go Required)
Download the latest archive for **Windows, Linux, or macOS** (`amd64` / `arm64`) with SHA-256 checksums directly from [GitHub Releases](https://github.com/LuisHSalvadori/lgpd-lint/releases/latest).

### Via Go
```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
```

### Via `pre-commit`
Add to `.pre-commit-config.yaml`:
```yaml
repos:
  - repo: https://github.com/LuisHSalvadori/lgpd-lint
    rev: v1.5.1
    hooks:
      - id: lgpd-lint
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
| `no-sinks` | `"false"` | Disable external AI/observability PII sink detection (`LGPD016`) |
| `baseline` | `""` | Optional path to a `.lgpd-baseline.json` SHA-256 baseline file |

---

## AI Agents: Native MCP Server & Agent Skill

### Native MCP Server (`lgpd-lint mcp`)
`lgpd-lint` includes a pure-Go, zero-dependency **Model Context Protocol (MCP)** server over `stdio`, exposing `lgpd_scan`, `lgpd_inventory`, `lgpd_mask_text`, and `lgpd_rules` as native tools for **Antigravity, Claude Code, Cursor, Gemini CLI, and Codex** (100% offline and non-destructive on disk):

```json
{
  "mcpServers": {
    "lgpd-lint": {
      "command": "lgpd-lint",
      "args": ["mcp"]
    }
  }
}
```

### AI Agent Skill
[`skills/lgpd-lint/SKILL.md`](skills/lgpd-lint/SKILL.md) follows the open Agent Skills format so AI coding assistants can automatically run `lgpd-lint scan` before commits, `lgpd-lint mask` before inspecting customer logs/CSVs, and `lgpd-lint seal` to protect `.env` secrets.

---

## Regulatory Alignment, Free License & No-Liability Disclaimer

Rule metadata references **LGPD (Law No. 13.709/2018 — Art. 5º I/II, Art. 6º III, Art. 46)** and **ANPD Resolution CD/ANPD No. 15/2024 (RCIS)** on security incident criteria.

`lgpd-lint` is **100% free, open-source software** licensed under the [MIT License](LICENSE). It is provided **"AS IS"**, without warranty of any kind, express or implied. The authors and contributors accept **no liability** for any claims, damages, regulatory penalties, or compliance outcomes resulting from its use. It is a technical security aid and does **not** replace legal counsel, formal compliance audits, or a Data Protection Officer (DPO).

For vulnerability disclosures, see [SECURITY.md](SECURITY.md). For AI agents and LLM indexing, see [llms.txt](llms.txt).

## License

MIT — see [LICENSE](LICENSE).

# Architecture & Security Design

This document explains the core architectural, cryptographic, and defensive engineering decisions behind **`lgpd-lint`**.

---

## 1. High-Level Pipeline

```mermaid
flowchart LR
    CLI["CLI / GitHub Action / AI Skill"] --> DISCOVERY["Hardened File Discovery<br/>(os.Lstat, .lgpdignore, lockfiles,<br/>NUL-byte sniff, 10 MB cap)"]
    CLI --> MCP["mcp<br/>(Read-Only JSON-RPC 2.0<br/>Workspace-Confined)"]
    MCP --> DISCOVERY
    DISCOVERY --> SCAN["scan<br/>(16 Rules + Span Precedence)"]
    DISCOVERY --> INV["inventory<br/>(9 Offline Schema Parsers)"]
    DISCOVERY --> MASK["mask<br/>(Right-to-Left Redaction)"]
    DISCOVERY --> SEAL["seal / unseal<br/>(AES-256-GCM + AAD v2)"]

    SCAN --> BASE["SHA-256 Baseline<br/>(Zero-PII Filter)"]
    BASE --> OUT1["Redacted Outputs (0o644)<br/>Text / JSON / SARIF 2.1.0"]
    INV --> OUT2["DPO / ROPA Outputs (0o644)<br/>Markdown / JSON / Safe CSV"]
    MASK --> OUT3["Atomic 0o600 Write<br/>(Secrets / Masked Files)"]
    SEAL --> OUT3
```

---

## 2. Six-Layer Anti-False-Positive Pipeline

A common failure mode of regex-only scanners is alert fatigue. `lgpd-lint` combines six deterministic layers to keep signal-to-noise high without relying on cloud LLMs or external dependencies:

| Layer | Mechanism | Concrete Examples |
| :--- | :--- | :--- |
| **1. Mathematical Checksums** | Official check-digit verification before emitting any finding. | CPF (Mod-11), CNPJ numeric & **2026 alphanumeric** (`ASCII - 48`), CNH (SENATRAN `dsc`), CNS/SUS (DATASUS `1/2` vs `7/8/9`), PIS/PASEP, Título de Eleitor (TSE UF `01..28` + SP/MG exception), IBAN BR (ISO 13616 Mod-97-10), Credit/Debit Cards (Luhn). |
| **2. IIN/BIN & Format Filtering** | Restricts card numbers to real issuer prefixes and rejects mixed date/time separators. | Visa, Mastercard, Maestro, Amex, Diners, JCB, Elo, Hipercard, Discover; rejects EAN-13 barcodes (`2000...`), ISO timestamps (`2026-01-02 15-30-42`), and unformatted 14-digit CNPJs. |
| **3. Span-Coverage Precedence** | Higher-specificity rules claim byte spans (`covered`) so lower-priority rules never double-count the same token. | `PEM > Payment Tokens > Messaging Tokens > Pix > CNS > Card > CNPJ > CNH > PIS > Voter ID > Bank/IBAN > CPF > Email > Phone`. |
| **4. Local Proximity Windows** | Ambiguous 11–15 digit IDs require a preceding keyword within a tight byte window with **no intervening digits**. | CNH (`28 B`), PIS (`24 B`), Título (`32 B`), CNS (`40 B`); prevents `pis=<PIS> cpf=<CPF>` from stealing the CPF. Bank agency+account pairs within `160 B` never span across intervening PII. |
| **5. Unicode & CamelCase Boundaries** | Word matching uses `unicode.IsLetter` + camelCase splitting + alphanumeric boundaries. | Prevents PT-BR false positives like `"órgão"` (`rg`) and `"lápis"` (`pis`); blocks hex hashes (`a11222333000181b`) and UUIDs (`f1198765-4321-...`); still detects `userCpf` and `userPassword` in `LGPD016`. |
| **6. Context & Noise Suppression** | Filters benign LLM/pagination compounds, static non-interpolated prompts, dummy placeholders, and lockfiles. | Ignores `max_tokens`, `prompt_token_count`, `next_page_token`, `csrf_token`, static `"Nunca peça cpf"`, `example.com`, `noreply@`, `package-lock.json`, `yarn.lock`, `go.sum`, `*.min.js`, and binary files. |

---

## 3. Architecture Decision Records (ADRs)

### ADR-001: Pure Go Standard Library (Zero External Dependencies)
- **Decision:** Keep `go.mod` completely free of third-party dependencies (`go 1.24` stdlib only) and ship a static `CGO_ENABLED=0` binary inside `FROM scratch`.
- **Rationale:** A security tool that inspects secrets, `.env` files, and production dumps must minimize its own supply-chain attack surface. Zero external modules means zero transitive CVEs, instant audits, and ~5 MB Docker images.
- **Conscious Trade-off:** `seal` uses stdlib `crypto/pbkdf2` (Go 1.24+) at **600,000 iterations** (OWASP 2023+ recommendation for PBKDF2-HMAC-SHA256) rather than pulling in external `golang.org/x/crypto/argon2`.

### ADR-002: Selective `.env` Vault (`AES-256-GCM` + Key-Bound AAD v2)
- **Envelope Format:** `ENC[AES256_GCM,v2,<base64(salt_16B || nonce_12B || ciphertext_with_16B_tag)>]`
- **Key-Bound AAD (`"AES256_GCM,v2:" + keyName`):** Every encrypted value authenticates its own `.env` variable name as Additional Authenticated Data. If an attacker with write access to `.env.sealed` copies the ciphertext from `DB_PASSWORD` into `APP_NAME` (or a logged variable), `gcm.Open` fails authentication — preventing *ciphertext swapping*. Legacy `v1` envelopes remain readable for backwards compatibility.
- **Per-Value Fresh Randomness:** Every `seal` generates a fresh 16-byte salt and 12-byte nonce from `crypto/rand`, eliminating nonce reuse.
- **Pre-KDF Length Check & Memory Hygiene:** `DecryptValueWithAAD` verifies `len(payload) >= 44` (`16 + 12 + 16`) *before* executing 600k PBKDF2 iterations (preventing cheap CPU DoS on malformed inputs) and clears derived key and plaintext byte buffers with `clear()`.
- **Safe Passphrase Entry:** Prefers `LGPD_LINT_KEY`, `--passphrase-stdin`, or an interactive hidden TTY prompt (`GetConsoleMode`/`SetConsoleMode` on Windows; `/dev/tty` + hardcoded `/bin/stty` or `/usr/bin/stty` on Unix to prevent `PATH` hijacking), with `SIGINT`/`SIGTERM` handlers to guarantee echo restoration.

### ADR-003: Zero-PII Whitespace-Normalized Baseline (`.lgpd-baseline.json`)
- **Decision:** Never store raw PII, matched previews, or file contents in baseline files.
- **Mechanism:** During `scanFile`, each line is whitespace-normalized (`strings.Join(strings.Fields(line), " ")`) and hashed in memory (`ContextHash`, marked `json:"-"` so it never leaks into JSON/SARIF). `internal/baseline` hashes `SHA256("lgpd-lint:v1\x00" + RuleID + "\x00" + normFile + "\x00" + ContextHash + "\x00" + occurrence)`.
- **Benefit:** Baselines survive line insertions, deletions, and re-indentation while remaining safe to commit to Git.

### ADR-004: Offline 9-Parser DPO / ROPA Inventory Engine (`internal/inventory`)
- **Decision:** Parse Go structs via stdlib `go/parser` + `go/ast` (including nested inline structs and `db`/`json` tags) alongside lightweight, state-machine parsers for SQL DDL (`CREATE TABLE` / `ALTER TABLE`), Prisma (`@map`/`@@map`/enums), TypeScript (`interface`/`type`/`class`), Python (Django, SQLAlchemy, Pydantic), Java/Kotlin (JPA/Hibernate `@Entity`/`@Table`/`@Column`/records/data classes), C# (EF Core POCOs/`[Table]`/`[Column]`/records), PHP (Laravel Eloquent/Schema migrations/Doctrine ORM), and COBOL Copybooks (`.cpy`/`.cbl`/`.cob` `DATA DIVISION`).
- **Precision:** Uses exact identifier tokenization (`camelCase`, `PascalCase`, `snake_case`, accent folding, letter-to-digit splitting) and negative filters (skipping boolean state flags like `email_verified`, audit timestamps like `created_at`, and surrogate FKs like `user_id` while preserving real IDs like `cpf_id`, `born_at`, and `is_minor`).
- **Compliance Alignment:** Maps fields to **LGPD Art. 5º I/II**, **Art. 11**, **Art. 14**, **Art. 37 (ROPA)**, **Art. 38 (RIPD trigger)**, and **ANPD Resolution CD/ANPD nº 15/2024 (RCIS)**.

### ADR-005: GitHub Code Scanning SARIF 2.1.0 Compliance
- **Decision:** Emit strict SARIF 2.1.0 with `ruleIndex`, `properties.security-severity` (`"3.1"`–`"9.8"`), `defaultConfiguration.level`, spaceless PascalCase rule identifiers, 1-based Unicode rune `startColumn`, and RFC 3986 percent-encoded forward-slash `artifactLocation.uri`.
- **Zero-Leak Guarantee:** All report previews pass through `RedactPreview`, `RedactLogSnippet`, or `RedactSinkSnippet`, ensuring GitHub Code Scanning alerts never contain raw CPFs, credit cards, prompts, or secrets.

---

## 4. Threat Model & Non-Goals

### Mitigated Threats
- **Symlink Traversal & Blocking DoS:** `os.Lstat` and `d.Type().IsRegular()` refuse symlinks, FIFOs, sockets, and device files; `f.Stat()` re-checks opened descriptors (TOCTOU guard); files are capped at `10 MB` (`2 MB` for `inventory`).
- **Partial Writes & Permission Hardening:** `atomicWriteFile` refuses symlink targets, creates a temp file in the destination directory, calls `Sync()`, applies `0o600` (with `0o700` parent dirs) for sensitive outputs (`seal`, `unseal`, `mask`) and `0o644` (with `0o755` parent dirs) for redacted reports, baselines, and DPO/ROPA inventories so non-root CI steps can read artifacts produced by Docker actions, and atomically renames into place.
- **MCP Workspace Confinement:** `internal/mcp` confines `lgpd_scan` (`path`, `baseline`) and `lgpd_inventory` (`path`) to the configured workspace root (`--root`, defaulting to CWD), resolving symlinks and rejecting path-traversal escapes with JSON-RPC errors.
- **Injection Defenses:** Terminal control/ANSI escape stripping (`sanitizeTerminal`), CSV Formula Injection neutralization (`safeCSVCell` for `=`, `+`, `-`, `@`, leading whitespace/newlines), Markdown pipe/backtick escaping (`escapeMD`), `--` end-of-flags preservation (`reorderFlags`), and Git ref/NUL-delimited path safety (`git diff -z`).
- **Zero Data Exfiltration:** No `net/http` usage anywhere in the binary; 100% offline execution.

### Explicit Non-Goals
- **Interprocedural Taint / Full Dataflow Analysis:** `LGPD006` and `LGPD016` perform fast lexical/multi-line tracking rather than whole-program compiler taint analysis.
- **Go String Immutability for Passphrases:** While derived `[]byte` keys and plaintext buffers are zeroed via `clear()`, Go `string` values (such as the input passphrase) are immutable and subject to garbage collection.
- **Legal Certification:** `lgpd-lint` provides technical security evidence and engineering guardrails; it does not replace legal counsel, formal audits, or a Data Protection Officer (DPO).

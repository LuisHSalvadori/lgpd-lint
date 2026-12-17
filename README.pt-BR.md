# lgpd-lint

> 🇺🇸 **[Read in English](README.md)**

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-luishsalvadori-lgpd-lint-0f53b398/badge.svg)](https://www.tensorblock.co/mcp/servers/github-luishsalvadori-lgpd-lint-0f53b398)

Scanner, anonimizador de PII brasileiro e cofre seletivo de `.env` focado na **LGPD**, escrito em **Go puro** (zero dependências externas, 100% offline).

[![CI](https://github.com/LuisHSalvadori/lgpd-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/LuisHSalvadori/lgpd-lint/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-LGPD%20Lint-blue?logo=github)](https://github.com/marketplace/actions/lgpd-lint)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

- **CLI rápida em binário único** (Windows, Linux e macOS) — zero dependências externas, eliminando risco de *supply-chain*.
- **GitHub Action pronta** com suporte a **SARIF 2.1.0** (integra direto na aba *Security* do GitHub).
- **Skill de IA inclusa** (`skills/lgpd-lint/SKILL.md`) para agentes de código auditarem e mascararem dados automaticamente.

---

## O que o `lgpd-lint` faz

### 1. `scan` — Detecta riscos LGPD no código, logs e arquivos de dados
Percorre o projeto (ignorando `.git`, `node_modules`, binários e regras do `.lgpdignore`) aplicando **validação matemática real** para reduzir falsos positivos:

| Regra | Severidade | O que detecta |
| :--- | :--- | :--- |
| `LGPD001` | `HIGH` | **CPF** válido (validação dos dígitos verificadores) |
| `LGPD002` | `MEDIUM` | **CNPJ** válido — numérico e **alfanumérico 2026** (IN RFB nº 2.229/2024) |
| `LGPD003` | `CRITICAL` | **Cartão de crédito ou débito** válido (IIN/BIN + Luhn) |
| `LGPD004` | `LOW` | **E-mail** pessoal (ignora `example.com`, `noreply` e caixas institucionais/DPO como `contato@`, `dpo@`, `privacidade@` — Art. 5º I e Art. 41 § 1º) |
| `LGPD005` | `LOW` | **Telefone / celular brasileiro** com DDD válido |
| `LGPD006` | `HIGH` | **Logs de dados sensíveis** (linha única e multi-linha em `console.log`, `print`, `fmt.Print`, `logger.*`, etc.) |
| `LGPD007` | `HIGH` | **CNH brasileira** válida (dígitos verificadores SENATRAN em contexto de habilitação) |
| `LGPD008` | `MEDIUM` | **Pix** EMV Copia e Cola e chave aleatória (EVP/UUID) em contexto Pix |
| `LGPD009` | `CRITICAL` | **Tokens de gateways de pagamento** (Stripe, Mercado Pago, Asaas, Pagar.me, PayPal, NuPay, Efí, AbacatePay, PagBank, OpenPix, Square, Adyen, Braintree, Stone, Cielo, Rede, Hotmart, Kiwify) |
| `LGPD010` | `CRITICAL` | **CNS / Cartão SUS** válido (15 dígitos DATASUS — dado pessoal sensível de saúde, Art. 5º II) |
| `LGPD011` | `HIGH` | **PIS / PASEP / NIS / NIT** válido (11 dígitos com dígito verificador) |
| `LGPD012` | `HIGH` | **Título de Eleitor** válido (12 dígitos TSE + UF válida) |
| `LGPD013` | `HIGH` | **IBAN brasileiro** válido (Mod-97) e pares estruturados de **agência + conta bancária** |
| `LGPD014` | `CRITICAL` | **Tokens de mensageria e e-mail** (WhatsApp/Meta Cloud API, Z-API, Evolution API, SendGrid, Resend, Twilio, Telegram Bot) |
| `LGPD015` | `CRITICAL` | **Chaves privadas PEM/PGP** e **certificados digitais ICP-Brasil A1** (`.pfx` / `.p12`) |
| `LGPD016` | `HIGH` | **Envio de PII para SDKs externos de IA/Observabilidade** (OpenAI, Anthropic, Gemini, LangChain, Sentry, Datadog, Bugsnag, NewRelic — Res. ANPD nº 19/2024) |

```bash
# Escanear o projeto atual
lgpd-lint scan .

# Escanear apenas arquivos staged (pre-commit) ou alterados em relação à main
lgpd-lint scan . --staged --fail-on high
lgpd-lint scan . --diff origin/main --fail-on high

# Congelar achados legados em baseline SHA-256 (zero PII bruto) e falhar só em vazamentos novos
lgpd-lint scan . --write-baseline .lgpd-baseline.json
lgpd-lint scan . --baseline .lgpd-baseline.json --fail-on high

# Gerar relatório SARIF (para GitHub Code Scanning)
lgpd-lint scan . --format sarif --out lgpd.sarif --fail-on high
```

#### Ignorando falsos positivos intencionais
- **Na linha:** adicione `lgpd-lint:ignore` no comentário da linha.
- **No projeto:** crie um arquivo `.lgpdignore` na raiz (suporta globs, `**` recursivo, diretórios `fixtures/` e negação `!arquivo.csv`):
  ```gitignore
  *_test.go
  **/testdata/**
  !testdata/verificar.csv
  ```

---

### 2. `inventory` — Mapa de Dados Pessoais para DPO / ROPA (Art. 37), RIPD (Art. 38) e Trackers Externos (Art. 33)
Lê **SQL DDL (`CREATE TABLE` / `ALTER TABLE`)**, **Prisma**, **Go structs (AST)**, **TypeScript interfaces/classes**, **modelos Python (Django/SQLAlchemy/Pydantic)**, **Java/Kotlin (JPA/Hibernate/records)**, **C# (EF Core/records)**, **PHP (Laravel Eloquent/migrations/Doctrine)**, **COBOL Copybooks (`.cpy`/`.cbl`/`.cob`)** e **operadores/trackers externos de front-end** (incluindo `.html`, `.js/.ts/.jsx/.tsx`, `.vue`, `.svelte`, `.astro`, `.php`/`.blade.php`, `.cshtml`, `.erb` — GA4/gtag, GTM, AdSense, Meta/TikTok/LinkedIn Pixel, Hotjar, Clarity, Mixpanel, Amplitude, PostHog, Segment, Sentry, Datadog RUM, Cloudflare Web Analytics, Plausible/Umami/Vercel, Intercom/HubSpot/RD Station/Crisp) 100% offline e gera um inventário completo classificando dados comuns (Art. 5º I), dados sensíveis (Art. 5º II), menores (Art. 14), dados financeiros/autenticação (RCIS Res. 15/2024) e transferências internacionais (Art. 33 / Res. 19/2024):

```bash
# Gerar relatório ROPA e triagem RIPD em Markdown
lgpd-lint inventory . --format markdown --out ROPA.md

# Ou exportar em JSON / CSV (com proteção anti Formula Injection)
lgpd-lint inventory . --format json --out ropa.json
lgpd-lint inventory . --format csv --out ropa.csv
```

---

### 3. `mask` — Mascara dados pessoais em `.csv`, `.json`, `.sql` e `.log`
Ideal para anonimizar dumps de produção antes de usar em ambiente de testes ou enviar logs para análise de IA:

```bash
lgpd-lint mask clientes.csv --out clientes_safe.csv
```

Exemplo:
```json
// Antes
{"nome":"João","cpf":"529.982.247-25","email":"joao.silva@gmail.com","tel":"(11) 98765-4321"}

// Depois
{"nome":"João","cpf":"***.***.***-**","email":"j***@gmail.com","tel":"(**) *****-4321"}
```

---

### 4. `seal` / `unseal` — Criptografia seletiva de variáveis `.env` (AES-256-GCM + AAD)
Criptografa apenas os **valores** escolhidos usando **AES-256-GCM** com **AAD vinculado ao nome da variável** (impedindo troca de ciphertext entre chaves) + **PBKDF2-HMAC-SHA256** (600.000 iterações OWASP, *salt* e *nonce* aleatórios por valor), mantendo os nomes das variáveis, `export` e comentários legíveis no Git:

```bash
# Prompt interativo oculto (não salva a senha no histórico do terminal)
lgpd-lint seal .env --keys DB_PASSWORD,API_KEY --out .env.sealed

# Ou via variável de ambiente / stdin para automação e CI
LGPD_LINT_KEY="sua-senha-mestre" lgpd-lint seal .env --keys DB_PASSWORD --out .env.sealed
echo "sua-senha-mestre" | lgpd-lint unseal .env.sealed --passphrase-stdin --out .env
```

---

## Arquitetura e Decisões de Segurança

O `lgpd-lint` foi projetado para **baixo falso positivo** e **superfície mínima de ataque**:
- **Zero dependências externas:** Go 1.24 puro (`CGO_ENABLED=0` em imagem `FROM scratch`), eliminando risco de *supply-chain*.
- **Pipeline anti-falso-positivo em 6 camadas:** dígitos verificadores oficiais, faixas IIN/BIN em cartões, precedência por *spans*, janelas de proximidade local, limites Unicode (`órgão`/`lápis`) e filtro de tokens benignos/lockfiles.
- **Criptografia robusta:** `ENC[AES256_GCM,v2,...]` com **AAD vinculado ao nome da chave**, **PBKDF2-HMAC-SHA256 (600.000 iterações)**, *salt*/*nonce* aleatórios por valor e limpeza de chaves em memória (`clear()`).
- **Saídas sem vazamento e I/O blindado:** relatórios mascaram valores e removem escapes ANSI; `.lgpd-baseline.json` guarda apenas hashes SHA-256; CSV protege contra *Formula Injection*; symlinks/FIFOs são recusados e escritas são atômicas (`0o600`).
- **Códigos de saída (Exit Codes):** `0` (limpo/ok), `1` (achados `>= --fail-on`), `2` (erro de uso/Git/I/O). Use `lgpd-lint rules` para listar as 16 regras.

> **Aprofundamento técnico:** veja [ARCHITECTURE.md](ARCHITECTURE.md) (diagrama Mermaid, ADRs e Threat Model), [SECURITY.md](SECURITY.md) e [llms.txt](llms.txt).

---

## Instalação

### Binários Pré-compilados (sem precisar instalar Go)
Baixe o binário pronto para **Windows, Linux ou macOS** (`amd64` / `arm64`) com `checksums.txt` SHA-256 direto na página de [GitHub Releases](https://github.com/LuisHSalvadori/lgpd-lint/releases/latest).

### Via Go
```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
```

### Via `pre-commit`
Adicione no `.pre-commit-config.yaml` do seu projeto:
```yaml
repos:
  - repo: https://github.com/LuisHSalvadori/lgpd-lint
    rev: v1.5.1
    hooks:
      - id: lgpd-lint
```

### Compilar localmente
```bash
git clone https://github.com/LuisHSalvadori/lgpd-lint.git
cd lgpd-lint
go build -o lgpd-lint ./cmd/lgpd-lint
```

---

## Uso como GitHub Action

### Verificação básica em Pull Requests
Adicione em `.github/workflows/lgpd.yml`:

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

### Integração com GitHub Code Scanning (SARIF 2.1.0)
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

      - name: Upload SARIF para aba Security
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: "lgpd.sarif"
```

### Inputs da Action

| Input | Padrão | Descrição |
| :--- | :--- | :--- |
| `path` | `"."` | Diretório ou arquivo a ser escaneado |
| `format` | `"text"` | Formato de saída: `text`, `json` ou `sarif` |
| `out` | `""` | Caminho opcional para salvar o relatório (ex: `lgpd.sarif`) |
| `min-severity` | `"low"` | Severidade mínima reportada: `low`, `medium`, `high`, `critical` |
| `fail-on` | `"high"` | Severidade mínima para falhar o pipeline (`none` para apenas alertar) |
| `no-logs` | `"false"` | Desativa a detecção de logs sensíveis (`LGPD006`) |
| `no-sinks` | `"false"` | Desativa a detecção de envio de PII para IA/observabilidade (`LGPD016`) |
| `baseline` | `""` | Caminho opcional para arquivo de baseline SHA-256 (`.lgpd-baseline.json`) |

---

## Agentes de IA: Servidor MCP Nativo e Skill

### Servidor MCP Nativo (`lgpd-lint mcp`)
O `lgpd-lint` inclui um servidor **Model Context Protocol (MCP)** em Go puro (zero dependências) via `stdio`, expondo `lgpd_scan`, `lgpd_inventory`, `lgpd_mask_text` e `lgpd_rules` como ferramentas nativas para **Antigravity, Claude Code, Cursor, Gemini CLI e Codex** (100% offline e somente leitura em disco):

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

### Uso como Skill de IA
O arquivo [`skills/lgpd-lint/SKILL.md`](skills/lgpd-lint/SKILL.md) segue o padrão aberto de Skills para agentes de código (Antigravity, Claude Code, Cursor, Gemini CLI, Codex). Basta apontar seu agente para a pasta `skills/lgpd-lint`.

---

## Alinhamento Regulatório, Licença Gratuita e Isenção de Responsabilidade

As referências das regras seguem a **LGPD (Lei nº 13.709/2018 — Art. 5º I/II, Art. 6º III, Art. 46)** e a **Resolução CD/ANPD nº 15/2024 (RCIS)** sobre incidentes de segurança.

O `lgpd-lint` é um **software 100% gratuito e open-source** sob a [Licença MIT](LICENSE), fornecido **"COMO ESTÁ" (*AS IS*)**, sem garantias de qualquer tipo, expressas ou implícitas. Os autores e contribuidores **não se responsabilizam** pelo uso da ferramenta, pelos resultados obtidos, por eventuais falhas de detecção, danos ou sanções regulatórias. Ele é um apoio técnico de segurança e **não substitui** consultoria jurídica, auditoria formal ou um Encarregado de Dados (DPO).

Para reporte de vulnerabilidades, veja [SECURITY.md](SECURITY.md).

## Licença

MIT — veja [LICENSE](LICENSE).

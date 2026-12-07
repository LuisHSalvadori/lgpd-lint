# lgpd-lint

> 🇺🇸 **[Read in English](README.md)**

Scanner, anonimizador de PII brasileiro e cofre seletivo de `.env` focado na **LGPD**, escrito em **Go puro** (zero dependências externas, 100% offline).

[![CI](https://github.com/LuisHSalvadori/lgpd-lint/actions/workflows/ci.yml/badge.svg)](https://github.com/LuisHSalvadori/lgpd-lint/actions/workflows/ci.yml)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-LGPD%20Lint-blue?logo=github)](https://github.com/marketplace/actions/lgpd-lint)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

- **CLI rápida em binário único** (Windows, Linux e macOS) — sem dependências externas.
- **GitHub Action pronta** com suporte a **SARIF 2.1.0** (integra direto na aba *Security* do GitHub).
- **Skill de IA inclusa** (`skills/lgpd-lint/SKILL.md`) para agentes de código auditarem e mascararem dados automaticamente.

---

## O que o `lgpd-lint` faz

### 1. `scan` — Detecta riscos LGPD no código, logs e arquivos de dados
Percorre o projeto (ignorando `.git`, `node_modules`, binários e regras do `.lgpdignore`) aplicando **validação matemática real** para reduzir falsos positivos:

| Regra | Severidade | O que detecta |
| :--- | :--- | :--- |
| `LGPD001` | `HIGH` | **CPF** válido (validação dos dígitos verificadores) |
| `LGPD002` | `MEDIUM` | **CNPJ** válido (validação dos dígitos verificadores) |
| `LGPD003` | `CRITICAL` | **Cartão de crédito** válido (algoritmo de Luhn) |
| `LGPD004` | `LOW` | **E-mail** pessoal (ignora `example.com` e `noreply`) |
| `LGPD005` | `LOW` | **Telefone / celular brasileiro** com DDD válido |
| `LGPD006` | `HIGH` | **Logs de dados sensíveis** (linha única e multi-linha em `console.log`, `print`, `fmt.Print`, `logger.*`, etc.) |
| `LGPD007` | `HIGH` | **CNH brasileira** válida (dígitos verificadores SENATRAN em contexto de habilitação) |
| `LGPD008` | `MEDIUM` | **Pix** EMV Copia e Cola e chave aleatória (EVP/UUID) em contexto Pix |
| `LGPD009` | `CRITICAL` | **Tokens de gateways brasileiros** (Mercado Pago, Asaas, Pagar.me) |

```bash
# Escanear o projeto atual
lgpd-lint scan .

# Gerar relatório JSON
lgpd-lint scan . --format json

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

### 2. `mask` — Mascara dados pessoais em `.csv`, `.json`, `.sql` e `.log`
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

### 3. `seal` / `unseal` — Criptografia seletiva de variáveis `.env`
Criptografa apenas os **valores** escolhidos usando **AES-256-GCM** + **PBKDF2-HMAC-SHA256** (600.000 iterações, *salt* e *nonce* aleatórios por valor), mantendo os nomes das variáveis e comentários legíveis no Git:

```bash
# Prompt interativo oculto (não salva a senha no histórico do terminal)
lgpd-lint seal .env --keys DB_PASSWORD,API_KEY --out .env.sealed

# Ou via variável de ambiente / stdin para automação e CI
LGPD_LINT_KEY="sua-senha-mestre" lgpd-lint seal .env --keys DB_PASSWORD --out .env.sealed
echo "sua-senha-mestre" | lgpd-lint unseal .env.sealed --passphrase-stdin --out .env
```

---

## Instalação

### Via Go
```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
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

---

## Uso como Skill de IA

O arquivo [`skills/lgpd-lint/SKILL.md`](skills/lgpd-lint/SKILL.md) segue o padrão aberto de Skills para agentes de código (Antigravity, Claude Code, Cursor, Gemini CLI, Codex). Basta apontar seu agente para a pasta `skills/lgpd-lint`.

---

## Alinhamento Regulatório, Licença Gratuita e Isenção de Responsabilidade

As referências das regras seguem a **LGPD (Lei nº 13.709/2018 — Art. 5º I/II, Art. 6º III, Art. 46)** e a **Resolução CD/ANPD nº 15/2024 (RCIS)** sobre incidentes de segurança.

O `lgpd-lint` é um **software 100% gratuito e open-source** sob a [Licença MIT](LICENSE), fornecido **"COMO ESTÁ" (*AS IS*)**, sem garantias de qualquer tipo, expressas ou implícitas. Os autores e contribuidores **não se responsabilizam** pelo uso da ferramenta, pelos resultados obtidos, por eventuais falhas de detecção, danos ou sanções regulatórias. Ele é um apoio técnico de segurança e **não substitui** consultoria jurídica, auditoria formal ou um Encarregado de Dados (DPO).

Para reporte de vulnerabilidades, veja [SECURITY.md](SECURITY.md).

## Licença

MIT — veja [LICENSE](LICENSE).

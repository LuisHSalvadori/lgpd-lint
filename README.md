# lgpd-lint

Scanner, anonimizador de PII brasileiro e cofre seletivo de `.env` focado na **LGPD**, escrito em **Go puro** (zero dependências externas, 100% offline).

- **CLI rápida em binário único** (Windows, Linux e macOS)
- **GitHub Action pronta** com suporte a **SARIF** (integra direto na aba *Security* do GitHub)
- **Skill de IA inclusa** (`skills/lgpd-lint/SKILL.md`) para agentes de código auditarem e mascararem dados automaticamente

---

## O que o `lgpd-lint` faz

### 1. `scan` — Detecta riscos LGPD no código, logs e arquivos de dados
Percorre o projeto (ignorando `.git`, `node_modules` e binários) aplicando **validação matemática real** para reduzir falsos positivos:

| Regra | Severidade | O que detecta |
| :--- | :--- | :--- |
| `LGPD001` | `HIGH` | CPF válido (validação dos dígitos verificadores) |
| `LGPD002` | `MEDIUM` | CNPJ válido (validação dos dígitos verificadores) |
| `LGPD003` | `CRITICAL` | Cartão de crédito válido (algoritmo de Luhn) |
| `LGPD004` | `LOW` | E-mail pessoal (ignora `example.com` e `noreply`) |
| `LGPD005` | `LOW` | Telefone / celular brasileiro com DDD válido |
| `LGPD006` | `HIGH` | Logs imprimindo variáveis sensíveis (`cpf`, `senha`, `rg`, `cartao`, etc.) |

```bash
# Escanear o projeto atual
lgpd-lint scan .

# Gerar relatório JSON
lgpd-lint scan --format json .

# Gerar relatório SARIF (para GitHub Code Scanning)
lgpd-lint scan --format sarif --out lgpd.sarif --fail-on high .
```

Para ignorar um falso positivo intencional em uma linha, adicione `lgpd-lint:ignore` no comentário da linha.

---

### 2. `mask` — Mascara dados pessoais em `.csv`, `.json`, `.sql` e `.log`
Ideal para anonimizar dumps de produção antes de usar em ambiente de testes ou enviar logs para análise de IA:

```bash
lgpd-lint mask --out clientes_safe.csv clientes.csv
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
# Criptografar apenas DB_PASSWORD e API_KEY
LGPD_LINT_KEY="sua-senha-mestre" lgpd-lint seal --keys DB_PASSWORD,API_KEY --out .env.sealed .env

# Descriptografar
LGPD_LINT_KEY="sua-senha-mestre" lgpd-lint unseal --out .env .env.sealed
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
        uses: LuisHSalvadori/lgpd-lint@v0.1.0
        with:
          path: "."
          fail-on: "high"
```

---

## Uso como Skill de IA

O arquivo [`skills/lgpd-lint/SKILL.md`](skills/lgpd-lint/SKILL.md) segue o padrão aberto de Skills para agentes de código (Antigravity, Claude Code, Cursor, Gemini CLI, Codex). Basta apontar seu agente para a pasta `skills/lgpd-lint`.

---

## Aviso Legal

O `lgpd-lint` é uma ferramenta **técnica open-source** voltada para ajudar desenvolvedores a identificar e reduzir riscos de exposição de dados pessoais. Ele **não substitui** consultoria jurídica, auditoria formal ou um Encarregado de Dados (DPO).

## Licença

MIT — veja [LICENSE](LICENSE).

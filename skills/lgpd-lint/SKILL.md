---
name: lgpd-lint
description: Audita código, logs, CSVs, JSONs e arquivos .env em busca de vazamentos de dados pessoais brasileiros (LGPD), mascara PII antes de compartilhar arquivos com IAs ou ambientes de teste, e criptografa variáveis sensíveis em arquivos .env usando AES-256-GCM. Use sempre que o usuário pedir revisão de LGPD, antes de commitar arquivos de dados/seed, ou antes de enviar logs/CSVs de clientes para análise.
---

# lgpd-lint — Skill de Privacidade e LGPD (100% Offline)

Use a CLI `lgpd-lint` para detectar e mitigar exposições de dados pessoais brasileiros sem enviar nenhum dado para serviços externos.

## Instalação rápida (se `lgpd-lint` não estiver no PATH)

```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
```

## Quando e como usar

### 1. Auditar repositório ou arquivos antes de commit / PR
```bash
lgpd-lint scan .
```
- Para saída estruturada (fácil de parsear): `lgpd-lint scan --format json .`
- Para GitHub Code Scanning: `lgpd-lint scan --format sarif --out lgpd.sarif .`
- Para filtrar severidade: `lgpd-lint scan --min-severity medium --fail-on high .`
- Para silenciar um falso positivo intencional em uma linha de código, adicione o comentário `lgpd-lint:ignore` na linha.

### 2. Mascarar PII brasileiro antes de analisar ou compartilhar arquivos
Sempre que o usuário tiver um `.csv`, `.json`, `.sql` ou `.log` com dados reais de clientes (CPF, CNPJ, cartão, e-mail, telefone), mascare antes de usar em testes ou compartilhar:
```bash
lgpd-lint mask --out arquivo_mascarado.csv arquivo_original.csv
```

### 3. Criptografar variáveis sensíveis em `.env`
Para proteger valores específicos mantendo os nomes das variáveis legíveis no Git (AES-256-GCM + PBKDF2-HMAC-SHA256):
```bash
LGPD_LINT_KEY="<senha-mestre>" lgpd-lint seal --keys DB_PASSWORD,API_KEY --out .env.sealed .env
```
Para restaurar:
```bash
LGPD_LINT_KEY="<senha-mestre>" lgpd-lint unseal --out .env .env.sealed
```

## Regras embutidas
- `LGPD001` (HIGH): CPF válido (validação de dígitos verificadores)
- `LGPD002` (MEDIUM): CNPJ válido (validação de dígitos verificadores)
- `LGPD003` (CRITICAL): Cartão de crédito válido (algoritmo de Luhn)
- `LGPD004` (LOW): E-mail pessoal exposto
- `LGPD005` (LOW): Telefone/celular brasileiro exposto
- `LGPD006` (HIGH): Impressão de variáveis sensíveis em logs (`console.log`, `print`, `fmt.Print`, etc.)

> **Nota:** `lgpd-lint` é uma ferramenta técnica de apoio à segurança e privacidade e não substitui um DPO ou assessoria jurídica.

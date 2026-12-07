---
name: lgpd-lint
description: Audita código, logs, CSVs, JSONs e arquivos .env em busca de vazamentos de dados pessoais brasileiros (LGPD), mascara PII antes de compartilhar arquivos com IAs ou ambientes de teste, e criptografa variáveis sensíveis em arquivos .env usando AES-256-GCM. Use sempre que o usuário pedir revisão de LGPD, antes de commitar arquivos de dados/seed, ou antes de enviar logs/CSVs de clientes para análise.
---

# lgpd-lint — Skill de Privacidade e LGPD (100% Offline)

Use a CLI `lgpd-lint` para detectar e mitigar exposições de dados pessoais brasileiros e tokens de gateways BR sem enviar nenhum dado para serviços externos.

## Instalação rápida (se `lgpd-lint` não estiver no PATH)

```bash
go install github.com/LuisHSalvadori/lgpd-lint/cmd/lgpd-lint@latest
```

## Quando e como usar

### 1. Auditar repositório ou arquivos antes de commit / PR
```bash
lgpd-lint scan .
```
- Para saída estruturada: `lgpd-lint scan . --format json`
- Para GitHub Code Scanning: `lgpd-lint scan . --format sarif --out lgpd.sarif`
- Para filtrar severidade: `lgpd-lint scan . --min-severity medium --fail-on high`
- Para silenciar falso positivo em uma linha, adicione `lgpd-lint:ignore`. Para arquivos/pastas, use `.lgpdignore` (suporta `**` e `!negação`).

### 2. Mascarar PII brasileiro antes de analisar ou compartilhar arquivos
Sempre que o usuário tiver um `.csv`, `.json`, `.sql` ou `.log` com dados reais de clientes (CPF, CNPJ, CNH, cartão, e-mail, telefone, Pix, tokens BR), mascare antes de usar em testes ou compartilhar:
```bash
lgpd-lint mask arquivo_original.csv --out arquivo_mascarado.csv
```

### 3. Criptografar variáveis sensíveis em `.env`
Para proteger valores específicos mantendo os nomes das variáveis legíveis no Git (AES-256-GCM + PBKDF2-HMAC-SHA256):
```bash
# Prompt interativo oculto (recomendado para humanos):
lgpd-lint seal .env --keys DB_PASSWORD,API_KEY --out .env.sealed

# Ou via variável de ambiente / stdin (para automação):
LGPD_LINT_KEY="<senha-mestre>" lgpd-lint seal .env --keys DB_PASSWORD --out .env.sealed
LGPD_LINT_KEY="<senha-mestre>" lgpd-lint unseal .env.sealed --out .env
```

## Regras embutidas
- `LGPD001` (HIGH): CPF válido (validação de dígitos verificadores)
- `LGPD002` (MEDIUM): CNPJ válido (validação de dígitos verificadores)
- `LGPD003` (CRITICAL): Cartão de crédito válido (algoritmo de Luhn)
- `LGPD004` (LOW): E-mail pessoal exposto
- `LGPD005` (LOW): Telefone/celular brasileiro exposto
- `LGPD006` (HIGH): Impressão de variáveis sensíveis em logs (linha única e multi-linha)
- `LGPD007` (HIGH): CNH brasileira válida (SENATRAN) em contexto de habilitação
- `LGPD008` (MEDIUM): Payload Pix EMV (Copia e Cola) ou chave aleatória Pix (EVP/UUID)
- `LGPD009` (CRITICAL): Token de API de gateway brasileiro (Mercado Pago, Asaas, Pagar.me)

> **Nota:** `lgpd-lint` é uma ferramenta técnica de apoio à segurança e privacidade e não substitui um DPO ou assessoria jurídica.

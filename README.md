# env-contract-cli

Guia de validação de variáveis de ambiente para CI/CD e pre-commit em Python 3.13 (apenas stdlib, zero dependências externas).

A ferramenta faz parse de arquivos `.env` (aspas simples e duplas, multiline, escapes, `export`, comentários e valores contendo `=`), valida tipos e segredos usando entropia de Shannon, detecta drift entre `.env` e `.env.example`, gera `.env.example` sanitizado e varre arquivos `.py`, `.js` e `.ts` atrás de variáveis usadas mas ausentes no contrato.

## Exemplo de `env.schema.json`

```json
{
  "APP_ENV": {
    "type": "enum",
    "values": ["dev", "staging", "prod"],
    "default": "dev"
  },
  "PORT": {
    "type": "port",
    "default": 8080
  },
  "DATABASE_URL": {
    "type": "url",
    "required": true,
    "description": "String de conexao com o banco"
  },
  "ADMIN_EMAIL": {
    "type": "email",
    "required": true
  },
  "JWT_SECRET": {
    "type": "str",
    "secret": true,
    "min_length": 16,
    "min_entropy": 3.5,
    "description": "Chave de assinatura dos tokens"
  },
  "FEATURE_PREFIX": {
    "type": "regex",
    "pattern": "v\\d+\\.\\d+",
    "required": false
  }
}
```

Tipos suportados: `str`, `int`, `float`, `bool`, `port`, `url`, `email`, `enum`, `regex`.

Chaves com `"secret": true` são recusadas se coincidirem com valores fracos conhecidos (`password`, `secret`, `changeme`, `123456`, etc.), se ficarem abaixo de `min_length` (padrão `8`) ou se a entropia de Shannon ficar abaixo de `min_entropy` (padrão `3.0` bits/caractere).

## Uso no CI e pre-commit

Validar `.env`, checar drift com `.env.example` e varrer código fonte:

```bash
python3 -m env_contract.cli check \
  --env .env \
  --schema env.schema.json \
  --example .env.example \
  --scan-dir src
```

Saída JSON para pipelines:

```bash
python3 -m env_contract.cli check --env .env --schema env.schema.json --format json
```

Gerar `.env.example` mascarando chaves secretas:

```bash
python3 -m env_contract.cli generate-example --schema env.schema.json --output .env.example
```

Executar apenas o scanner de variáveis não declaradas no código:

```bash
python3 -m env_contract.cli scan --dir src --schema env.schema.json
```

### Exemplo de hook `.git/hooks/pre-commit`

```sh
#!/bin/sh
set -e
python3 -m env_contract.cli check --env .env --schema env.schema.json --example .env.example --scan-dir src
```

### Códigos de saída

- `0`: contrato atendido sem drift nem variáveis não declaradas.
- `1`: violação de schema, segredo fraco, drift ou variável usada no código sem declaração.
- `2`: erro de leitura, `.env` malformado, JSON inválido ou erro de sintaxe Python.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

# Litestar OWASP Auth Template

Template enxuto de autenticação e autorização no padrão **OWASP** construído com **Litestar + PostgreSQL 17 + Valkey 8**, criado como exemplo prático de referência da skill [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect).

---

## Motivação e Contexto

Este repositório nasceu para provar na prática que **segurança rigorosa não exige arquitetura inchada**.

Em vez de espalhar autenticação por dezenas de arquivos com `RepositoryPort`, `UnitOfWork` Protocol, `InMemoryRepository` fakes, fábricas `composition.py` ou scripts AST customizados, este template aplica os princípios da [`lean-python-architect`](https://github.com/Rafaelp122/lean-python-architect) (**Escopo S — App Enxuta**):

* **Baterias nativas primeiro:** usa `SQLAlchemyPlugin` (`advanced-alchemy`), `RedisStore`, `CSRFConfig`, `LoggingConfig`, `exception_handlers` (RFC 7807), `AbstractAuthenticationMiddleware` e `msgspec.Struct` (`msgspec.convert`) diretamente do Litestar.
* **Sem abstrações especulativas:** zero interfaces/ports sobre PostgreSQL ou Valkey; persistência e sessão são testadas contra **containers reais** com limpeza por teste.
* **Separação por responsabilidade e chamador:** `auth/` mantém tudo plano em arquivos coesos — separando apenas `guards.py` (middleware/guards transversais usados pelo app) e `sessions.py` (estado efêmero no Valkey + rate limit) dos fluxos de credenciais (`service.py`) e rotas (`routes.py`).
* **Governança mínima:** [AGENTS.md](AGENTS.md) com apenas 20 linhas + tooling padrão (`uv`, `ruff`, `basedpyright`, `pytest`).

> **Por que é um template e não um pacote `pip`?**
> Autenticação real muda conforme o modelo de usuário, papéis e regras de cada produto. Copiar este slice e adaptá-lo direto no repositório destino evita o inchaço de uma biblioteca genérica cheia de ganchos e configurações.

---

## Critérios OWASP Implementados

| Controle / Guia OWASP | O que foi implementado | Onde no código |
| :--- | :--- | :--- |
| **Password Storage** | Hash `Argon2id` via `pwdlib[argon2]` fora do event loop (`anyio.to_thread.run_sync`), política de 12 chars mínimos e limite de 128 bytes UTF-8 (anti-DoS de CPU), rehash automático no login | [`src/app/auth/domain.py`](src/app/auth/domain.py), [`src/app/auth/service.py`](src/app/auth/service.py) |
| **Anti-Enumeração & Timing Safety** | Dummy verify com Argon2id quando o usuário não existe no login; `POST /register` calcula o hash antes do `INSERT` e retorna `202 Accepted` uniforme sem revelar contas existentes; resposta única `"Invalid credentials."` | [`src/app/auth/service.py`](src/app/auth/service.py), [`src/app/auth/routes.py`](src/app/auth/routes.py) |
| **Session Management** | Tokens opacos aleatórios (`secrets.token_urlsafe(32)`), persistindo **apenas o digest SHA-256** no Valkey (`RedisStore`); cookies `HttpOnly`, `SameSite=Lax`, `Secure` obrigatório fora de `development`; rotação no login (anti-*session fixation*); `/logout` e `/logout-all` instantâneo via `session_version` | [`src/app/auth/sessions.py`](src/app/auth/sessions.py), [`src/app/auth/routes.py`](src/app/auth/routes.py), [`src/app/config.py`](src/app/config.py) |
| **CSRF & Security Headers** | `CSRFConfig` (double-submit cookie) ativo para rotas mutáveis autenticadas por cookie; headers `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` e `Cache-Control: no-store` em `/api/v1/auth/*` | [`src/app/main.py`](src/app/main.py) |
| **Brute-Force & Rate Limiting (API4)** | Contadores atômicos em script Lua no Valkey por IP (`/register` e `/login`), por `(IP + hash do e-mail)` no `/login` e por `(user_id + IP)` no `/password` retornando `429` + `Retry-After`; lockout temporário após 5 falhas; `trust_proxy_headers` opt-in | [`src/app/auth/sessions.py`](src/app/auth/sessions.py), [`src/app/auth/service.py`](src/app/auth/service.py), [`src/app/auth/routes.py`](src/app/auth/routes.py) |
| **Autorização BOLA/IDOR (API1) & BFLA (API5)** | Guard `require_admin` em `/api/v1/admin/users`, isolamento estrito por `owner_id` no slice de exemplo `items/` e paginação limitada (`limit` `1..100`, `offset >= 0`) em listagens | [`src/app/auth/guards.py`](src/app/auth/guards.py), [`src/app/items/service.py`](src/app/items/service.py), [`src/app/items/routes.py`](src/app/items/routes.py) |
| **Logs Estruturados & Sanitização de Erros** | Logs JSON em linha única (`JsonFormatter`) com `X-Request-ID` (`ContextVar`), redação automática de segredos (`password`, `token`, `secret`, `cookie`, `authorization`, `csrf`, `session_id`), registro interno de `internal_message`/tracebacks e respostas RFC 7807 (`application/problem+json`) sanitizadas para erros de domínio, validação (`ValidationException`), `HTTPException` e `500` | [`src/app/logging.py`](src/app/logging.py), [`src/app/errors.py`](src/app/errors.py), [`src/app/main.py`](src/app/main.py) |
| **Fail-Fast Config** | `SECRET_KEY >= 32 bytes` e `COOKIE_SECURE=True` obrigatórios fora de `development` | [`src/app/config.py`](src/app/config.py) |

---

## Documentação dos Módulos

- [`docs/auth.md`](docs/auth.md) — Responsabilidades dos arquivos (`models.py`, `domain.py`, `guards.py`, `sessions.py`, `service.py`, `routes.py`), endpoints, controles OWASP, eventos de log e sanitização de erros.
- [`docs/items.md`](docs/items.md) — Estrutura do slice de referência (`models.py`, `service.py`, `routes.py`), isolamento Anti-IDOR por `owner_id`, paginação limitada e eventos/erros.

---

## Estrutura do Projeto

```text
.
├── AGENTS.md                        # Governança enxuta (20 linhas)
├── pyproject.toml                   # uv, ruff, basedpyright (strict), pytest
├── compose.yaml                     # PostgreSQL 17 + Valkey 8
├── alembic/                         # Migrações de schema (users + items)
├── src/app/
│   ├── config.py                    # Settings fail-fast fora de development
│   ├── errors.py                    # Hierarquia DomainError + handlers sanitizados -> RFC 7807
│   ├── logging.py                   # JsonFormatter, redação de segredos e RequestLoggingMiddleware
│   ├── main.py                      # App Litestar (debug=False), plugins, lifespan, headers
│   ├── auth/
│   │   ├── models.py                # Role (StrEnum) e User (UUIDv7AuditBase)
│   │   ├── domain.py                # Regras puras, bounds, SHA-256, decisões rate-limit/lockout
│   │   ├── guards.py                # SessionAuthenticationMiddleware, provide_current_user, require_admin
│   │   ├── sessions.py              # Sessões opacas no Valkey e rate limit atômico em Lua
│   │   ├── service.py               # register, login, change_password, list_users, Argon2id
│   │   └── routes.py                # Contratos msgspec.Struct, cookies, AuthController, AdminController
│   └── items/                       # Slice mínimo de referência para testar Anti-IDOR (API1)
│       ├── models.py
│       ├── service.py
│       └── routes.py
├── docs/
│   ├── auth.md                      # Documentação do módulo auth
│   └── items.md                     # Documentação do módulo items
└── tests/
    ├── conftest.py                  # Fixtures contra Postgres 17 e Valkey 8 reais
    ├── test_auth_domain.py          # Testes unitários puros (zero mocks)
    ├── test_auth_owasp.py           # Testes de integração de todos os controles OWASP
    ├── test_authz_idor.py           # Testes de integração BOLA/IDOR e BFLA + paginação
    └── test_logging_and_errors.py   # Testes de JSON logging, redação, X-Request-ID e sanitização
```

---

## Como Executar e Validar

### Pré-requisitos
* Python 3.12+
* [`uv`](https://github.com/astral-sh/uv)
* Docker e Docker Compose

### Setup local e testes
```bash
cp .env.example .env
docker compose up -d
uv sync
uv run alembic upgrade head

# Qualidade e testes reais (Postgres + Valkey)
uv run ruff check .
uv run ruff format --check .
uv run basedpyright
uv run pytest -v
```

### Servidor local
```bash
uv run granian --interface asgi --reload app.main:app
```

---

## Como Usar como Template

1. Clique em **Use this template** no GitHub (ou clone o repositório).
2. Adapte `Role` e os campos de `User` em [`src/app/auth/models.py`](src/app/auth/models.py) para o seu domínio e gere uma nova migration com Alembic.
3. Substitua o slice de demonstração [`src/app/items/`](src/app/items/) pelos módulos reais da sua aplicação, mantendo o padrão de filtro explícito por titularidade (`owner_id`) ou papel via [`src/app/auth/guards.py`](src/app/auth/guards.py).

---

## Licença

MIT — veja [`LICENSE`](LICENSE).

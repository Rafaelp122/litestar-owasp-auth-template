# AGENTS.md

## 1. Stack & Comandos
- Gerenciador: `uv` (Python >=3.12, nunca `pip` global).
- Infra local: `docker compose up -d` (PostgreSQL 17 + Valkey 8).
- Migrações: `uv run alembic upgrade head`.
- Checagens: `uv run ruff check . && uv run ruff format --check . && uv run basedpyright && uv run pytest`.

## 2. Estrutura & Fronteiras (Scope S)
- Slices planos em `src/app/auth/` (`models.py`, `domain.py`, `guards.py`, `sessions.py`, `service.py`, `routes.py`) e `src/app/items/` (`models.py`, `service.py`, `routes.py`), além de `config.py`, `errors.py` e `main.py`.
- Regras puras (zero I/O) em `domain.py`; funções `async def` em `service.py` (sem classes `*Service` stateless nem `composition.py`).
- Baterias nativas do Litestar: `SQLAlchemyPlugin` (`advanced-alchemy`), `RedisStore` (Valkey), `CSRFConfig`, `ProblemDetailsPlugin` e `msgspec.Struct`.

## 3. Regras Inegociáveis
- Zero `RepositoryPort`, `UnitOfWork` Protocol, `InMemoryRepository` ou scripts AST customizados / `tach.toml`.
- OWASP obrigatório: Argon2id (`pwdlib`), política de senha 12–128 bytes, anti-enumeração timing-safe, sessão opaca via hash SHA-256 no Valkey + cookie `HttpOnly; SameSite=Lax`, rotação no login, `logout-all` via `session_version`, `CSRFConfig`, rate limit (`429` + `Retry-After`) + lockout no Valkey e Anti-IDOR por `owner_id`.
- Erros internos contextuais (valor ofensivo + formato esperado) mapeados para RFC 7807 (`application/problem+json`) sem vazar segredos.

## 4. Definition of Done
- `ruff check`, `ruff format --check`, `basedpyright`, `pytest` (contra Postgres e Valkey reais) e `gitleaks` passam com código de saída 0.

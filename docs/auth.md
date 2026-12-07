# Módulo `auth` (`src/app/auth/`)

Slice responsável por identidade, autenticação OWASP, gerenciamento de sessões opacas no Valkey, rate limiting, lockout e controle de acesso baseado em papel (RBAC/BFLA).

## Estrutura de Arquivos

| Arquivo | Responsabilidade |
| :--- | :--- |
| [`models.py`](../src/app/auth/models.py) | `Role` (`StrEnum`: `user`, `admin`) e entidade `User` (`UUIDv7AuditBase`: `email`, `password_hash`, `role`, `is_active`, `session_version`). |
| [`domain.py`](../src/app/auth/domain.py) | Regras puras sem I/O: `normalize_email`, `validate_password_policy` (12 chars min, 128 bytes UTF-8 max), `hash_session_token`, `hash_identifier`, `evaluate_rate_limit`, `evaluate_lockout` e structs `SessionPayload`, `RateLimitDecision`, `LockoutDecision`. |
| [`guards.py`](../src/app/auth/guards.py) | `SessionAuthenticationMiddleware`, `provide_current_user` e guard `require_admin` (proteção BFLA / OWASP API5). |
| [`sessions.py`](../src/app/auth/sessions.py) | Estado efêmero no Valkey: contadores atômicos em script Lua (`record_counter_window`, `check_rate_limit`), emissão/rotação/revogação de sessões (`create_session`, `authenticate_session`, `logout_session`, `logout_all_sessions`). |
| [`service.py`](../src/app/auth/service.py) | Casos de uso assíncronos (`register_user`, `login_user`, `change_password`, `list_users`) com `Argon2id` (`pwdlib`) via `anyio.to_thread.run_sync`. |
| [`routes.py`](../src/app/auth/routes.py) | Contratos `msgspec.Struct` (`forbid_unknown_fields=True`), cookies `HttpOnly; SameSite=Lax`, `AuthController` e `AdminController`. |

## Endpoints

| Método & Rota | Auth / CSRF | Descrição |
| :--- | :--- | :--- |
| `POST /api/v1/auth/register` | Pública / Isenta | Cadastro com anti-enumeração (`202 Accepted` uniforme) e rate limit por IP. |
| `POST /api/v1/auth/login` | Pública / Isenta | Autenticação timing-safe, lockout, rotação de sessão e emissão de cookie. |
| `POST /api/v1/auth/logout` | Cookie / CSRF | Revoga a sessão atual no Valkey e expira o cookie. |
| `POST /api/v1/auth/logout-all` | Cookie / CSRF | Incrementa `User.session_version` no PostgreSQL, invalidando todas as sessões. |
| `POST /api/v1/auth/password` | Cookie / CSRF | Valida senha atual (com rate limit), atualiza hash, sobe `session_version` e rotaciona sessão. |
| `GET /api/v1/auth/me` | Cookie | Retorna o usuário autenticado (`UserResponse`, sem `password_hash`) e renova cookie CSRF. |
| `GET /api/v1/admin/users` | Cookie + `require_admin` | Lista usuários com paginação limitada (`limit` 1..100, `offset` >= 0). |

## Controles OWASP Aplicados

- **Senhas:** `Argon2id` fora do event loop, mínimo de 12 caracteres, máximo de 128 bytes UTF-8 (anti-DoS de CPU) e rehash automático no login.
- **Anti-Enumeração:** Dummy verify em login para contas inexistentes e hash antes do `INSERT` no `/register` com resposta `202` idêntica.
- **Sessões Opacas:** `secrets.token_urlsafe(32)` no cookie; apenas o digest SHA-256 é persistido no Valkey (`auth:sess:<sha256>`). Rotação no login e revogação global via `session_version`.
- **Rate Limit & Lockout:** Script Lua atômico no Valkey retornando `429` + header `Retry-After`.

## Decisões, Ordem de Barreiras e Trade-offs

| Operação | Ordem das Barreiras | Efeitos (PostgreSQL & Valkey) | Decisão & Trade-off |
| :--- | :--- | :--- | :--- |
| **`POST /register`** | Validação estrita (`12..128` UTF-8 bytes) → rate limit por IP → `Argon2id` → `INSERT` com captura de duplicidade. | Valkey incrementa janela `auth:rl:register:{client_ip}`. PostgreSQL insere `User` (`session_version=1`) apenas se email único. | Responder `202 Accepted` e executar `Argon2id` **antes** do `INSERT` elimina enumeração por status e timing; o custo de CPU em colisão é contido pelo rate limit de IP. |
| **`POST /login`** | Rate limit por IP → rate limit `(IP + email_hash)` → lockout (`auth:lock:{email_hash}`) → lookup `User` → `Argon2id` (ou dummy hash) → limpeza de falhas / emissão de sessão. | PostgreSQL apenas lê `User` (ou atualiza `password_hash` no rehash). Valkey lê/incrementa `auth:rl:login:*`, `auth:fail:{email_hash}` / `auth:lock:{email_hash}`, ou cria sessão em `RedisStore` (`auth:sess:` + `<sha256>`). | Bloqueios em Valkey evitam writes de contenção no Postgres sob força bruta; sendo estado efêmero, um restart do Valkey limpa lockouts ativos (aceitável pois o rate limit reinicia rápido). |
| **Autenticação de Sessão** | Cookie opaco → `RedisStore.get(sha256, renew_for=...)` → `SELECT` `User` por PK → `is_active` e `payload.session_version == user.session_version`. | Valkey renova TTL de forma deslizante (`renew_for`); Postgres lê `User` por PK sem locks. Sessão inválida ou com versão antiga é removida no ato. | Checar `session_version` contra o Postgres garante revogação global O(1) sem varrer chaves no Valkey, ao custo de 1 lookup leve por PK por requisição autenticada (preferível a JWT zumbi). |
| **`POST /logout-all` & `/password`** | Sessão + CSRF → (em `/password`: rate limit `auth:rl:pwd:{user.id}:{client_ip}`, validação da senha atual, política da nova) → incremento `session_version` → revogação/rotação. | Postgres incrementa `User.session_version` (e atualiza `password_hash` em `/password`). Valkey apaga a sessão antiga (e cria nova em `/password`). | Usar `RedisStore` para sessões aproveita a bateria do Litestar; já o rate limit usa `redis.asyncio` + script Lua porque `Store` nativo não expõe `{count, ttl}` atômico em 1 round-trip. Rotacionar a sessão em `/password` mantém o dispositivo atual logado enquanto derruba demais sessões. |

## Logs Estruturados e Sanitização de Erros

- **Eventos emitidos (`app.auth.*`):** `auth.register.accepted`, `auth.login.succeeded`, `auth.login.failed`, `auth.login.locked`, `auth.rate_limited`, `auth.logout`, `auth.logout_all`, `auth.password_changed`, `auth.password_change.failed`, `authz.admin_forbidden`.
- **Privacidade nos logs:** Identificam apenas `user_id` e/ou `email_hash` (SHA-256); nunca registram senhas, tokens de sessão ou cookies brutos. `JsonFormatter` ([`src/app/logging.py`](../src/app/logging.py)) redacta automaticamente chaves sensíveis (`password`, `token`, `secret`, `cookie`, `authorization`, `csrf`, `session_id`).
- **Respostas HTTP vs Logs Internos:** [`src/app/errors.py`](../src/app/errors.py) registra `internal_message` (com chaves internas como `auth:rl:*`, `session_version`, `token_hash[:12]` ou detalhes de validação) apenas no log JSON (`WARNING`/`ERROR`) e retorna ao cliente exclusivamente `application/problem+json` (RFC 7807 / RFC 9457) com `public_detail` seguro.

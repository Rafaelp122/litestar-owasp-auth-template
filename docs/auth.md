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

## Logs Estruturados e Sanitização de Erros

- **Eventos emitidos (`app.auth.*`):** `auth.register.accepted`, `auth.login.succeeded`, `auth.login.failed`, `auth.login.locked`, `auth.rate_limited`, `auth.logout`, `auth.logout_all`, `auth.password_changed`, `auth.password_change.failed`, `authz.admin_forbidden`.
- **Privacidade nos logs:** Identificam apenas `user_id` e/ou `email_hash` (SHA-256); nunca registram senhas, tokens de sessão ou cookies brutos. `JsonFormatter` ([`src/app/logging.py`](../src/app/logging.py)) redacta automaticamente chaves sensíveis (`password`, `token`, `secret`, `cookie`, `authorization`, `csrf`, `session_id`).
- **Respostas HTTP vs Logs Internos:** [`src/app/errors.py`](../src/app/errors.py) registra `internal_message` (com chaves internas como `auth:rl:*`, `session_version`, `token_hash[:12]` ou detalhes de validação) apenas no log JSON (`WARNING`/`ERROR`) e retorna ao cliente exclusivamente `application/problem+json` (RFC 7807 / RFC 9457) com `public_detail` seguro.

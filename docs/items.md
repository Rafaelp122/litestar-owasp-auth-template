# Módulo `items` (`src/app/items/`)

Slice de referência mínimo demonstrando isolamento estrito de recursos por titularidade (**Anti-IDOR / BOLA — OWASP API1**) e paginação limitada (**OWASP API4**).

## Estrutura de Arquivos

| Arquivo | Responsabilidade |
| :--- | :--- |
| [`models.py`](../src/app/items/models.py) | Entidade `Item` (`UUIDv7AuditBase`) com `owner_id` (`ForeignKey("users.id", ondelete="CASCADE")`, indexado) e `title` (`String(200)`). |
| [`service.py`](../src/app/items/service.py) | Funções `create_item`, `list_items`, `get_item` e `delete_item` filtrando sempre por `Item.owner_id == owner_id`. |
| [`routes.py`](../src/app/items/routes.py) | `ItemController` (`/api/v1/items`) com contratos `msgspec.Struct` (`CreateItemRequest` com `forbid_unknown_fields=True`, `ItemResponse`). |

## Endpoints

| Método & Rota | Auth / CSRF | Descrição |
| :--- | :--- | :--- |
| `POST /api/v1/items` | Cookie / CSRF | Cria um item associado a `current_user.id` (`201 Created`). |
| `GET /api/v1/items` | Cookie | Lista apenas os itens do usuário autenticado (`limit` 1..100, `offset` >= 0). |
| `GET /api/v1/items/{item_id:uuid}` | Cookie | Recupera item filtrando `id == item_id` e `owner_id == current_user.id`. |
| `DELETE /api/v1/items/{item_id:uuid}` | Cookie / CSRF | Remove item verificando `owner_id == current_user.id` (`204 No Content`). |

## Isolamento Anti-IDOR e Paginação

- Consultas de leitura e exclusão (`get_item`, `delete_item`) exigem simultaneamente `Item.id == item_id` e `Item.owner_id == owner_id`.
- Quando um item não existe ou pertence a outro usuário, o serviço retorna uniformemente `404 Not Found` (`NotFoundError` com `public_detail="Resource not found."`), sem confirmar a existência de registros de terceiros.
- Listagens aplicam limites explícitos no nível da assinatura (`Parameter(ge=1, le=100)` e `Parameter(ge=0)`).

## Decisões e Trade-offs

- **Filtro por titularidade na query vs verificação pós-fetch:** filtrar `owner_id` direto no `WHERE` reduz risco de regressão em futuros callers e evita vazamento de metadados; retornar `404` em vez de `403` impede enumeração de UUIDs entre contas, ficando o evento `authz.idor_not_found` nos logs para diferenciar erro de ataque.
- **Paginação `limit`/`offset` limitada (`1..100`):** atende listagens iniciais sem estado de cursor e contém OWASP API4; se o volume por usuário crescer para dezenas de milhares de itens, o próximo passo é migrar para keyset pagination por `(created_at, id)` preservando os contratos de erro.

## Logs Estruturados e Erros

- Tentativas de acesso ou remoção a itens inexistentes ou de outro `owner_id` emitem o evento `authz.idor_not_found` (`WARNING`) com `owner_id` e `item_id` no log JSON interno, correlacionados via `request_id`.
- Falhas de validação de entrada (título vazio/excedendo 200 caracteres, UUID inválido, `limit`/`offset` fora do intervalo ou campos extras no JSON) retornam `application/problem+json` sanitizado sem expor detalhes internos de parser ou banco.

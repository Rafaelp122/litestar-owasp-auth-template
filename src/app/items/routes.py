from typing import Annotated
from uuid import UUID

import msgspec
from litestar import Controller, delete, get, post
from litestar.di import NamedDependency
from litestar.params import FromPath, JSONBody, Parameter
from litestar.status_codes import HTTP_201_CREATED, HTTP_204_NO_CONTENT
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.models import User
from app.items import service
from app.items.models import Item


class CreateItemRequest(msgspec.Struct, forbid_unknown_fields=True):
    title: str


class ItemResponse(msgspec.Struct, kw_only=True):
    id: UUID
    owner_id: UUID
    title: str


def _item_to_response(item: Item) -> ItemResponse:
    return ItemResponse(id=item.id, owner_id=item.owner_id, title=item.title)


class ItemController(Controller):
    path = "/api/v1/items"

    @post("", status_code=HTTP_201_CREATED)
    async def create(
        self,
        data: JSONBody[CreateItemRequest],
        current_user: NamedDependency[User],
        db_session: NamedDependency[AsyncSession],
    ) -> ItemResponse:
        item = await service.create_item(db_session, owner_id=current_user.id, title=data.title)
        return _item_to_response(item)

    @get("")
    async def list_own(
        self,
        current_user: NamedDependency[User],
        db_session: NamedDependency[AsyncSession],
        limit: Annotated[int, Parameter(ge=1, le=100)] = 20,
        offset: Annotated[int, Parameter(ge=0)] = 0,
    ) -> list[ItemResponse]:
        items = await service.list_items(
            db_session,
            owner_id=current_user.id,
            limit=limit,
            offset=offset,
        )
        return [_item_to_response(item) for item in items]

    @get("/{item_id:uuid}")
    async def retrieve(
        self,
        item_id: FromPath[UUID],
        current_user: NamedDependency[User],
        db_session: NamedDependency[AsyncSession],
    ) -> ItemResponse:
        item = await service.get_item(db_session, owner_id=current_user.id, item_id=item_id)
        return _item_to_response(item)

    @delete("/{item_id:uuid}", status_code=HTTP_204_NO_CONTENT)
    async def remove(
        self,
        item_id: FromPath[UUID],
        current_user: NamedDependency[User],
        db_session: NamedDependency[AsyncSession],
    ) -> None:
        await service.delete_item(db_session, owner_id=current_user.id, item_id=item_id)

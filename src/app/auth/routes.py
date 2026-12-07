from typing import Annotated, Any
from uuid import UUID

import msgspec
from litestar import Controller, Request, Response, get, post
from litestar.datastructures import Cookie, State
from litestar.di import NamedDependency
from litestar.params import JSONBody, Parameter
from litestar.status_codes import HTTP_200_OK, HTTP_202_ACCEPTED
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth import service, sessions
from app.auth.guards import require_admin
from app.auth.models import Role, User
from app.config import Settings


class RegisterRequest(msgspec.Struct, forbid_unknown_fields=True):
    email: str
    password: str


class LoginRequest(msgspec.Struct, forbid_unknown_fields=True):
    email: str
    password: str


class ChangePasswordRequest(msgspec.Struct, forbid_unknown_fields=True):
    current_password: str
    new_password: str


class UserResponse(msgspec.Struct, kw_only=True):
    id: UUID
    email: str
    role: Role
    is_active: bool


class MessageResponse(msgspec.Struct, kw_only=True):
    detail: str


def _user_to_response(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
    )


def _extract_client_ip(request: Request[Any, Any, State], settings: Settings) -> str:
    if settings.trust_proxy_headers:
        forwarded_for = request.headers.get("x-forwarded-for", "")
        first_hop = forwarded_for.split(",", 1)[0].strip()
        if first_hop:
            return first_hop
        real_ip = request.headers.get("x-real-ip", "").strip()
        if real_ip:
            return real_ip
    if request.client and request.client.host:
        return request.client.host
    return "unidentified"


def _build_session_cookie(settings: Settings, raw_token: str) -> Cookie:
    return Cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        max_age=settings.session_ttl_seconds,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


def _build_expired_session_cookie(settings: Settings) -> Cookie:
    return Cookie(
        key=settings.session_cookie_name,
        value="",
        max_age=0,
        expires=0,
        path="/",
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
    )


class AuthController(Controller):
    path = "/api/v1/auth"

    @post(
        "/register",
        status_code=HTTP_202_ACCEPTED,
        exclude_from_auth=True,
        exclude_from_csrf=True,
    )
    async def register(
        self,
        data: JSONBody[RegisterRequest],
        request: Request[Any, Any, State],
        db_session: NamedDependency[AsyncSession],
        settings: NamedDependency[Settings],
    ) -> MessageResponse:
        valkey: Redis = request.app.state.valkey
        client_ip = _extract_client_ip(request, settings)
        await service.register_user(
            db_session,
            valkey,
            email=data.email,
            password=data.password,
            client_ip=client_ip,
            settings=settings,
        )
        return MessageResponse(detail="If the account can be created, it is ready to sign in.")

    @post(
        "/login",
        status_code=HTTP_200_OK,
        exclude_from_auth=True,
        exclude_from_csrf=True,
    )
    async def login(
        self,
        data: JSONBody[LoginRequest],
        request: Request[Any, Any, State],
        db_session: NamedDependency[AsyncSession],
        settings: NamedDependency[Settings],
    ) -> Response[UserResponse]:
        valkey: Redis = request.app.state.valkey
        session_store = request.app.stores.get("sessions")
        client_ip = _extract_client_ip(request, settings)
        existing_token = request.cookies.get(settings.session_cookie_name)

        user, raw_token = await service.login_user(
            db_session,
            valkey,
            session_store,
            email=data.email,
            password=data.password,
            client_ip=client_ip,
            existing_session_token=existing_token,
            settings=settings,
        )
        return Response(
            content=_user_to_response(user),
            status_code=HTTP_200_OK,
            cookies=[_build_session_cookie(settings, raw_token)],
        )

    @post("/logout", status_code=HTTP_200_OK)
    async def logout(
        self,
        request: Request[User, str, State],
        settings: NamedDependency[Settings],
    ) -> Response[MessageResponse]:
        session_store = request.app.stores.get("sessions")
        await sessions.logout_session(
            session_store,
            raw_token=request.auth,
            user_id=request.user.id,
        )
        return Response(
            content=MessageResponse(detail="Logged out."),
            status_code=HTTP_200_OK,
            cookies=[_build_expired_session_cookie(settings)],
        )

    @post("/logout-all", status_code=HTTP_200_OK)
    async def logout_all(
        self,
        request: Request[User, str, State],
        current_user: NamedDependency[User],
        db_session: NamedDependency[AsyncSession],
        settings: NamedDependency[Settings],
    ) -> Response[MessageResponse]:
        session_store = request.app.stores.get("sessions")
        await sessions.logout_all_sessions(
            db_session,
            session_store,
            user=current_user,
            raw_token=request.auth,
        )
        return Response(
            content=MessageResponse(detail="All sessions revoked."),
            status_code=HTTP_200_OK,
            cookies=[_build_expired_session_cookie(settings)],
        )

    @post("/password", status_code=HTTP_200_OK)
    async def change_password(
        self,
        data: JSONBody[ChangePasswordRequest],
        request: Request[User, str, State],
        current_user: NamedDependency[User],
        db_session: NamedDependency[AsyncSession],
        settings: NamedDependency[Settings],
    ) -> Response[MessageResponse]:
        valkey: Redis = request.app.state.valkey
        session_store = request.app.stores.get("sessions")
        client_ip = _extract_client_ip(request, settings)
        new_token = await service.change_password(
            db_session,
            valkey,
            session_store,
            user=current_user,
            current_password=data.current_password,
            new_password=data.new_password,
            current_token=request.auth,
            client_ip=client_ip,
            settings=settings,
        )
        return Response(
            content=MessageResponse(detail="Password updated."),
            status_code=HTTP_200_OK,
            cookies=[_build_session_cookie(settings, new_token)],
        )

    @get("/me")
    async def me(self, current_user: NamedDependency[User]) -> UserResponse:
        return _user_to_response(current_user)


class AdminController(Controller):
    path = "/api/v1/admin"
    guards = (require_admin,)

    @get("/users")
    async def get_users(
        self,
        db_session: NamedDependency[AsyncSession],
        limit: Annotated[int, Parameter(ge=1, le=100)] = 20,
        offset: Annotated[int, Parameter(ge=0)] = 0,
    ) -> list[UserResponse]:
        users = await service.list_users(db_session, limit=limit, offset=offset)
        return [_user_to_response(user) for user in users]

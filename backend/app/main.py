"""PromptShield FastAPI application factory."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.api import admin, auth, chat, traffic
from app.config import get_settings
from app.db.models import Base
from app.db.session import engine
from app.guards.pii import get_pii_redactor
from app.security.headers import security_headers_middleware
from app.security.rate_limit import limiter

logger = logging.getLogger("promptshield")


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    Base.metadata.create_all(engine)  # TODO: replace with Alembic migrations
    get_pii_redactor()  # load Presidio once at startup, not on the first user request
    yield


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(
        title="PromptShield",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if s.expose_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if s.expose_docs else None,
    )

    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]

    app.add_middleware(
        CORSMiddleware,
        allow_origins=s.allowed_origins,  # exact origins only; never "*" with credentials
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT"],
        allow_headers=["Authorization", "Content-Type", "If-Match", s.csrf_header_name],
        expose_headers=["X-Request-ID", "X-PromptShield-Action", "ETag"],
    )
    app.middleware("http")(security_headers_middleware)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        # Full details go to server logs; clients get a generic message (T-22, C-34).
        request_id = getattr(request.state, "request_id", None)
        logger.exception("Unhandled error", extra={"request_id": request_id})
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error", "request_id": request_id},
        )

    @app.get("/health", tags=["ops"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(auth.router)
    app.include_router(admin.router)
    app.include_router(chat.router)
    app.include_router(traffic.router)
    return app


app = create_app()

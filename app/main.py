from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text

from .auth import router as auth_router
from .database import Base, engine
from .migrate import run_migrations
from .ratelimit import limiter
from .users import router as users_router


def create_app() -> FastAPI:
    app = FastAPI(
        title="SecureAuth API",
        description="JWT authentication with refresh-token rotation, role-based access control and rate limiting.",
        version="1.0.0",
    )

    app.state.limiter = limiter

    @app.middleware("http")
    async def no_store_auth_responses(request: Request, call_next):
        """Token and user responses must not sit in a proxy or browser cache."""
        response = await call_next(request)
        if request.url.path.startswith(("/auth", "/users")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RateLimitExceeded)
    async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
        return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Try again later."})

    Base.metadata.create_all(bind=engine)
    run_migrations(engine)

    app.include_router(auth_router)
    app.include_router(users_router)

    @app.get("/health")
    def health():
        """Liveness plus a one-row database round trip, so a dead database is not reported healthy."""
        try:
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse(status_code=503, content={"status": "unavailable", "database": "unreachable"})
        return {"status": "ok", "database": "ok"}

    return app


app = create_app()

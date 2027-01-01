import re

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from slowapi.errors import RateLimitExceeded
from sqlalchemy import text

from .auth import router as auth_router
from .database import Base, engine
from .migrate import run_migrations
from .ratelimit import limiter
from .users import router as users_router


# slowapi reports the limit it hit as text, e.g. "5 per 1 minute".
# A year, so a browser that has seen the API once stops trying plain http at all.
HSTS_VALUE = "max-age=31536000; includeSubDomains"

_RATE_WINDOW_RE = re.compile(r"per\s+(\d+)\s+(second|minute|hour|day)", re.IGNORECASE)
_RATE_UNIT_SECONDS = {"second": 1, "minute": 60, "hour": 3600, "day": 86400}


def rate_limit_wait_seconds(detail: str) -> int | None:
    """Seconds covered by the window of a limit string, or None if unreadable."""
    match = _RATE_WINDOW_RE.search(detail or "")
    if match is None:
        return None
    return int(match.group(1)) * _RATE_UNIT_SECONDS[match.group(2).lower()]


def create_app() -> FastAPI:
    app = FastAPI(
        title="SecureAuth API",
        description="JWT authentication with refresh-token rotation, role-based access control and rate limiting.",
        version="1.0.0",
    )

    app.state.limiter = limiter

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        """Headers that stop a browser guessing what a response is.

        Without nosniff a browser may treat a JSON body as something else, and
        without a frame rule the API's own pages can be embedded by another
        site. Both are cheap to set on every response.
        """
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        # A browser ignores this over plain http, and a proxy in front of the app
        # terminates TLS, so the scheme seen here is http unless the proxy says
        # otherwise. Sending it on plain http would pin a developer's localhost to
        # https for a year and break every other project on that machine.
        forwarded = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        if request.url.scheme == "https" or forwarded == "https":
            response.headers.setdefault("Strict-Transport-Security", HSTS_VALUE)
        return response

    @app.middleware("http")
    async def no_store_auth_responses(request: Request, call_next):
        """Token and user responses must not sit in a proxy or browser cache."""
        response = await call_next(request)
        if request.url.path.startswith(("/auth", "/users")):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RateLimitExceeded)
    async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
        # Same reason as the account lockout: a 429 that says when the window
        # ends lets a client back off instead of retrying blind. The wait is the
        # whole window, which is the longest the caller can need to wait.
        wait = rate_limit_wait_seconds(str(exc.detail))
        headers = {"Retry-After": str(wait)} if wait else None
        return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded. Try again later."},
                            headers=headers)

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

from datetime import timezone

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from .database import get_db
from .models import User
from .security import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)

# A 401 has to say how to authenticate (RFC 7235), and clients use this header
# to tell "your token expired, refresh it" apart from "you may not do that".
BEARER_CHALLENGE = {"WWW-Authenticate": "Bearer"}


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve the bearer token to an active user, or 401."""
    if credentials is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing bearer token", headers=BEARER_CHALLENGE)
    payload = decode_access_token(credentials.credentials)
    if payload is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token", headers=BEARER_CHALLENGE)
    try:
        user_id = int(payload["sub"])
    except (KeyError, TypeError, ValueError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token", headers=BEARER_CHALLENGE) from None
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found or deactivated", headers=BEARER_CHALLENGE)
    # A password change ends access tokens minted before it. Seconds are the
    # finest granularity an access token records, so one issued in the same
    # second as the change survives until it expires.
    if user.password_changed_at is not None:
        changed_at = int(user.password_changed_at.replace(tzinfo=timezone.utc).timestamp())
        if int(payload.get("iat", 0)) < changed_at:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token", headers=BEARER_CHALLENGE)
    return user


def require_role(role: str):
    """Dependency factory: allow only users with the given role."""

    def checker(user: User = Depends(get_current_user)) -> User:
        if user.role != role:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role '{role}'")
        return user

    return checker

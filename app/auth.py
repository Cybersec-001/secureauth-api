import secrets
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .database import get_db
from .deps import get_current_user
from .models import RefreshToken, User
from .ratelimit import limiter
from .schemas import (LoginRequest, Message, RefreshRequest, RegisterRequest,
                      TokenPair, UserOut)
from .security import (create_access_token, create_refresh_token, hash_password,
                       hash_token, verify_password)

router = APIRouter(prefix="/auth", tags=["auth"])


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


# Failed logins per email. The limiter above is per IP; this covers one account
# being guessed from many addresses.
# bcrypt hashes at most this many bytes of a password and raises on anything
# longer, so a pasted long string must be refused before it reaches it.
MAX_PASSWORD_BYTES = 72


def _too_long(password: str) -> bool:
    return len(password.encode("utf-8")) > MAX_PASSWORD_BYTES


LOGIN_MAX_FAILURES = 5
LOGIN_LOCKOUT_SECONDS = 300
_login_failures: dict = {}


def _login_locked(email: str, now: float | None = None) -> bool:
    entry = _login_failures.get(email)
    return bool(entry) and entry[1] > (time.time() if now is None else now)


# A cap on the table itself: the prune above drops addresses nobody has tried
# for a while, but a burst of distinct addresses keeps every entry fresh, and
# the table would grow with the attack instead of with the user base.
LOGIN_MAX_TRACKED = 500


def _evict_oldest_login_failures(overflow: int, keep: str = "") -> None:
    """Drop entries once a burst of distinct addresses fills the table.

    Unlocked addresses go first, least recently tried first. A locked one is
    given up only when nothing else is left, because forgetting a lockout
    would hand the guesser their attempts back. `keep` is the attempt being
    recorded: it is the whole point of the call, so it never makes way.
    """
    if overflow <= 0:
        return
    unlocked = sorted((item for item in _login_failures.items()
                       if not item[1][1] and item[0] != keep),
                      key=lambda item: item[1][2])
    for address, _entry in unlocked[:overflow]:
        _login_failures.pop(address, None)
        overflow -= 1
    if overflow <= 0:
        return
    locked = sorted((item for item in _login_failures.items()
                     if item[1][1] and item[0] != keep),
                    key=lambda item: item[1][1])
    for address, _entry in locked[:overflow]:
        _login_failures.pop(address, None)


def _record_login_failure(email: str) -> None:
    now = time.time()
    entry = _login_failures.get(email)
    count = (entry[0] if entry else 0) + 1
    until = 0.0
    if count >= LOGIN_MAX_FAILURES:
        until = now + LOGIN_LOCKOUT_SECONDS
        count = 0
    _login_failures[email] = (count, until, now)
    for stale, value in list(_login_failures.items()):
        if (value[1] and value[1] <= now) or now - value[2] > LOGIN_LOCKOUT_SECONDS:
            _login_failures.pop(stale, None)
    _evict_oldest_login_failures(len(_login_failures) - LOGIN_MAX_TRACKED, keep=email)


# Pre-computed bcrypt hash used to equalize login timing: unknown emails
# still run one verification so response time does not reveal whether an
# account exists (account-enumeration timing oracle).
_DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def _issue_token_pair(user: User, db: Session) -> TokenPair:
    # Housekeeping: rows for tokens that have already expired can never be
    # used again, so drop this user's before adding another.
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user.id,
        # The column is timezone-naive (SQLite drops the offset), so compare in UTC without one.
        RefreshToken.expires_at < datetime.now(timezone.utc).replace(tzinfo=None),
    ).delete()
    access = create_access_token(user.id, user.role)
    refresh, expires_at = create_refresh_token(user.id)
    db.add(RefreshToken(user_id=user.id, token_hash=hash_token(refresh), expires_at=expires_at))
    db.commit()
    return TokenPair(access_token=access, refresh_token=refresh)


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
def register(request: Request, body: RegisterRequest, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if _too_long(body.password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"Password must be at most {MAX_PASSWORD_BYTES} bytes")
    if not body.password.strip():
        # min_length counts the spaces, so a password of spaces would pass it.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Password must not be only spaces")
    if body.password.strip().lower() == email:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Password must not be the email address")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
    user = User(email=email, hashed_password=hash_password(body.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenPair)
@limiter.limit("5/minute")
def login(request: Request, body: LoginRequest, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if _too_long(body.password):
        # Nothing that long can match a stored hash, so fail like a wrong
        # password instead of letting bcrypt raise.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    if _login_locked(email):
        # Say when the wait ends, in the body and in Retry-After, so a client
        # can back off instead of guessing.
        until = _login_failures[email][1]
        wait = max(1, int(until - time.time()) + 1)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                            f"Too many failed attempts for this account. Try again in {wait} seconds.",
                            headers={"Retry-After": str(wait)})
    user = db.query(User).filter(User.email == email).first()
    if user is None:
        # Burn one verification on a dummy hash so this path takes the
        # same time as a real password check, then fail identically.
        verify_password(body.password, _DUMMY_HASH)
        _record_login_failure(email)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    if not verify_password(body.password, user.hashed_password):
        _record_login_failure(email)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account is deactivated")
    _login_failures.pop(email, None)
    return _issue_token_pair(user, db)


@router.post("/refresh", response_model=TokenPair)
@limiter.limit("10/minute")
def refresh(request: Request, body: RefreshRequest, db: Session = Depends(get_db)):
    """Rotate: the used refresh token is revoked and a fresh pair is issued."""
    stored = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_token(body.refresh_token)
    ).first()
    if stored is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown refresh token")
    if stored.revoked:
        if stored.rotated:
            # A rotated token came back: treat it as leaked and end every session
            # this account still has, so the thief and the owner both re-authenticate.
            db.query(RefreshToken).filter(
                RefreshToken.user_id == stored.user_id, RefreshToken.revoked.is_(False)
            ).update({"revoked": True})
            db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token already used or revoked")
    if stored.expires_at.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
        # The row can never be used again, so drop it instead of keeping it for
        # the life of the database.
        db.delete(stored)
        db.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token expired")
    stored.revoked = True  # rotation: one refresh token is usable exactly once
    stored.rotated = True
    user = db.get(User, stored.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found or deactivated")
    return _issue_token_pair(user, db)


@router.post("/logout", response_model=Message)
def logout(body: RefreshRequest, db: Session = Depends(get_db)):
    """Revoke the caller's refresh token. Unknown tokens are treated as already logged out."""
    stored = db.query(RefreshToken).filter(
        RefreshToken.token_hash == hash_token(body.refresh_token)
    ).first()
    if stored is not None:
        stored.revoked = True
        db.commit()
    return Message(detail="Logged out")


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)):
    return user


@router.post("/change-password", response_model=TokenPair)
@limiter.limit("5/minute")
def change_password(
    request: Request,
    body: ChangePasswordRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Change the caller's password and sign out every other session."""
    if _too_long(body.current_password):
        # Checked before verify: the bcrypt backend raises past its limit.
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    if not verify_password(body.current_password, user.hashed_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Current password is incorrect")
    if _too_long(body.new_password):
        raise HTTPException(status.HTTP_400_BAD_REQUEST,
                            f"Password must be at most {MAX_PASSWORD_BYTES} bytes")
    if not body.new_password.strip():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "New password must not be only spaces")
    if body.new_password == body.current_password:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "New password must differ from the current one")
    if body.new_password.strip().lower() == user.email.strip().lower():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Password must not be the email address")
    user.hashed_password = hash_password(body.new_password)
    user.password_changed_at = datetime.now(timezone.utc)
    # The guesses that were counting towards a lockout were guesses at a
    # password that no longer exists, and the caller just proved they own the
    # account. Clearing the counter lets the new password work immediately
    # instead of leaving the owner locked out for the rest of the window.
    _login_failures.pop(user.email.strip().lower(), None)
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user.id, RefreshToken.revoked.is_(False)
    ).update({"revoked": True})
    db.commit()
    # Every older token is dead now, including the caller's, so hand back a
    # fresh pair instead of making the person sign in again on this device.
    return _issue_token_pair(user, db)

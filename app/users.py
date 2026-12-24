from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from .database import get_db
from .deps import require_role
from .models import User
from .schemas import RoleUpdate, UserOut

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def list_users(
    response: Response,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    role: str | None = Query(None, pattern="^(user|admin)$"),
    email: str | None = Query(None, max_length=255),
    db: Session = Depends(get_db),
    _: User = Depends(require_role("admin")),
):
    """Admin only: one page of registered users, oldest first.

    `role` narrows to one role; `email` matches a case-insensitive substring,
    which is how an admin finds an account when they only remember part of it.
    """
    query = db.query(User)
    if role is not None:
        query = query.filter(User.role == role)
    if email:
        # The address is matched as text, so escape the LIKE wildcards: a search
        # for "a_b" must not also match "axb", and "%" must match nothing.
        needle = email.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.filter(User.email.ilike(f"%{needle}%", escape="\\"))
    # The page is capped, so tell the caller how many rows the filter matched.
    response.headers["X-Total-Count"] = str(query.count())
    return query.order_by(User.id).offset(offset).limit(limit).all()


@router.patch("/{user_id}/role", response_model=UserOut)
def update_role(
    user_id: int,
    body: RoleUpdate,
    db: Session = Depends(get_db),
    _: User = Depends(require_role("admin")),
):
    """Admin only: promote/demote a user's role."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    if user.role == "admin" and body.role != "admin" and user.is_active:
        # Demoting the only active admin would leave nobody able to manage users.
        # An inactive admin is not one of them, so demoting one is always safe.
        admins = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).count()
        if admins <= 1:
            raise HTTPException(status_code=409, detail="Cannot remove the last active admin")
    user.role = body.role
    db.commit()
    db.refresh(user)
    return user

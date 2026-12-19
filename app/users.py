from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from .database import get_db
from .deps import require_role
from .models import User
from .schemas import RoleUpdate, UserOut

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def list_users(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(require_role("admin")),
):
    """Admin only: one page of registered users, oldest first."""
    return db.query(User).order_by(User.id).offset(offset).limit(limit).all()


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
    if user.role == "admin" and body.role != "admin":
        # Demoting the only active admin would leave nobody able to manage users.
        admins = db.query(User).filter(User.role == "admin", User.is_active.is_(True)).count()
        if admins <= 1:
            raise HTTPException(status_code=409, detail="Cannot remove the last active admin")
    user.role = body.role
    db.commit()
    db.refresh(user)
    return user

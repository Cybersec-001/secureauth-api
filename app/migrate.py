"""Upgrades for databases created before a code change.

`Base.metadata.create_all` only creates missing tables; it never alters an
existing one, so a database made by an earlier version needs these steps run
against it. Everything here is idempotent, so it is safe on every startup.
"""
from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine


class MigrationError(RuntimeError):
    """A migration cannot be applied without guessing how to merge data."""


def add_rotated_column(engine: Engine) -> bool:
    """Add refresh_tokens.rotated to a database that predates it.

    Existing rows were issued before replay detection existed, so they start
    as "not rotated": replaying one still fails, but it no longer ends the
    account's other sessions on the strength of a guess.
    """
    inspector = inspect(engine)
    if "refresh_tokens" not in inspector.get_table_names():
        return False
    if "rotated" in {column["name"] for column in inspector.get_columns("refresh_tokens")}:
        return False
    with engine.begin() as conn:
        conn.execute(text(
            "ALTER TABLE refresh_tokens ADD COLUMN rotated BOOLEAN NOT NULL DEFAULT FALSE"
        ))
    return True


def add_password_changed_column(engine: Engine) -> bool:
    """Add users.password_changed_at for databases created before it existed.

    Existing accounts start with NULL, which means "no password change seen
    yet", so their current access tokens keep working until they expire.
    """
    inspector = inspect(engine)
    if "users" not in inspector.get_table_names():
        return False
    if "password_changed_at" in {column["name"] for column in inspector.get_columns("users")}:
        return False
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE users ADD COLUMN password_changed_at DATETIME"))
    return True


def normalize_emails(engine: Engine) -> int:
    """Lowercase stored addresses, refusing to merge rows that collide.

    Login compares the address exactly against what is stored, so a legacy
    mixed-case row would no longer match the lowercased input. Two legacy rows
    that differ only by case or spacing would collapse into one address, and
    choosing which account survives is not a decision this migration gets to
    make: it stops and names them instead.
    """
    if "users" not in inspect(engine).get_table_names():
        return 0
    with engine.begin() as conn:
        rows = conn.execute(text("SELECT id, email FROM users")).all()
        by_address: dict[str, list[int]] = {}
        for row in rows:
            by_address.setdefault(row.email.strip().lower(), []).append(row.id)
        collisions = {address: ids for address, ids in by_address.items() if len(ids) > 1}
        if collisions:
            detail = "; ".join(f"{address} -> ids {sorted(ids)}" for address, ids in collisions.items())
            raise MigrationError(
                "Cannot lowercase user emails: these rows differ only by case or spacing, "
                f"so merging them would be a guess: {detail}"
            )
        changed = 0
        for row in rows:
            lowered = row.email.strip().lower()
            if lowered != row.email:
                conn.execute(text("UPDATE users SET email = :email WHERE id = :id"),
                             {"email": lowered, "id": row.id})
                changed += 1
    return changed


def run_migrations(engine: Engine) -> dict:
    """Apply every upgrade this version knows about."""
    return {
        "rotated_column_added": add_rotated_column(engine),
        "password_changed_column_added": add_password_changed_column(engine),
        "emails_normalized": normalize_emails(engine),
    }

from __future__ import annotations

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine


def apply_schema_migrations(engine: Engine) -> None:
    inspector = inspect(engine)
    if "policies" not in inspector.get_table_names():
        return

    columns = {c["name"] for c in inspector.get_columns("policies")}
    statements: list[str] = []

    if "version" not in columns:
        statements.append("ALTER TABLE policies ADD COLUMN version INTEGER NOT NULL DEFAULT 1")
    if "supersedes_policy_id" not in columns:
        statements.append("ALTER TABLE policies ADD COLUMN supersedes_policy_id VARCHAR(64)")
    if "activation_status" not in columns:
        statements.append("ALTER TABLE policies ADD COLUMN activation_status VARCHAR(32) NOT NULL DEFAULT 'active'")
    if "activated_at" not in columns:
        statements.append("ALTER TABLE policies ADD COLUMN activated_at DATETIME")
    if "rollback_of_policy_id" not in columns:
        statements.append("ALTER TABLE policies ADD COLUMN rollback_of_policy_id VARCHAR(64)")

    if not statements:
        return

    with engine.begin() as conn:
        for stmt in statements:
            conn.execute(text(stmt))

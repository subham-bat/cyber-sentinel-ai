"""Tiny forward-only migration: add columns that exist in the models but not yet in the database.

SQLAlchemy's create_all() creates missing tables but never alters existing ones, so a database
created by an older version would break when a model gains a column. Added columns are nullable.
"""
from __future__ import annotations

from sqlalchemy import MetaData, inspect, text
from sqlalchemy.engine import Engine


def ensure_columns(engine: Engine, metadata: MetaData) -> list[str]:
    added: list[str] = []
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    quote = engine.dialect.identifier_preparer.quote
    with engine.begin() as conn:
        for table in metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            have = {column["name"] for column in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in have:
                    continue
                column_type = column.type.compile(dialect=engine.dialect)
                conn.execute(text(f"ALTER TABLE {quote(table.name)} ADD COLUMN {quote(column.name)} {column_type}"))
                added.append(f"{table.name}.{column.name}")
    return added

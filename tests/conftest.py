"""Pytest configuration for async tests using anyio and clean DB."""

import os
from pathlib import Path
import pytest

# Ensure tests use an isolated test database
os.environ["DATABASE_URL"] = "sqlite:///./test_night_watch.db"


@pytest.fixture(scope="session", autouse=True)
def clean_test_db():
    from app.db import Base
    from app.db.session import db_session, engine, init_db
    from app.security.auth import seed_default_users
    import app.db.models  # noqa: F401

    Base.metadata.drop_all(bind=engine)
    init_db()
    with db_session() as db:
        seed_default_users(db)
    yield
    engine.dispose()
    db_file = Path("test_night_watch.db")
    if db_file.exists():
        try:
            db_file.unlink()
        except OSError:
            pass


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"

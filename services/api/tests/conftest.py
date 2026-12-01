"""Shared test fixtures for CodeFort API test suites."""

import shutil
import tempfile
from pathlib import Path
import pytest
from httpx import ASGITransport, AsyncClient
from app.main import app
from app.services.persistence import persistent_store


@pytest.fixture(scope="session", autouse=True)
def isolated_test_database():
    """Routes persistence store to an isolated temporary SQLite database during pytest runs."""
    tmp_dir = tempfile.mkdtemp(prefix="codefort_test_db_")
    db_path = str(Path(tmp_dir) / "test_codefort.db")
    persistent_store.reconfigure(db_path)
    yield db_path
    shutil.rmtree(tmp_dir, ignore_errors=True)


@pytest.fixture
async def client():
    """AsyncClient fixture with ASGI transport bound to CodeFort FastAPI app."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as ac:
        yield ac

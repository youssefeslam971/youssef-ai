"""Test setup: a throwaway database and workspace for the whole session."""

import os
import tempfile
from pathlib import Path

import pytest

_TMP = Path(tempfile.mkdtemp(prefix="youssef-ai-tests-"))
os.environ["AI_PROVIDER"] = "mock"
os.environ["DATABASE_PATH"] = str(_TMP / "test.db")
os.environ["WORKSPACE_DIR"] = str(_TMP / "workspace")
os.environ["AUDIT_ANCHOR_PATH"] = str(_TMP / "audit_anchor.jsonl")


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.db import init_db
    from app.main import app

    init_db()
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(scope="session")
def workspace_dir():
    return Path(os.environ["WORKSPACE_DIR"])

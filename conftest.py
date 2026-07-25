"""
Test configuration.

Design decision: DATABASE_URL must be overridden *before* core.config is
first imported anywhere (Settings is read once at import time), so this
happens at the very top of conftest.py, which pytest always imports
before collecting test modules in the same directory.
"""

import os

TEST_DB_PATH = os.path.join(os.path.dirname(__file__), "_test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"

import pytest  # noqa: E402


@pytest.fixture(autouse=True, scope="session")
def _setup_test_database():
    from database.db import init_db

    init_db()
    yield
    if os.path.exists(TEST_DB_PATH):
        os.remove(TEST_DB_PATH)

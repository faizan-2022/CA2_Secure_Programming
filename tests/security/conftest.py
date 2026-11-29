"""Fresh throwaway database for every test; never touches real data."""
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

# Seeded demo accounts published in the project README (not real credentials).
USERS = {
    "jdoe": "password1",     # staff, owns claims 1 and 2
    "rsmith": "letmein",     # staff, owns claim 3
    "achen": "Summer2026",   # finance, owns claim 4
    "admin": "admin",        # admin, owns claim 5
}


@pytest.fixture
def project(tmp_path):
    """Copy the application to a temporary folder and seed it there."""
    work = tmp_path / "app"
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns(
        ".git", ".venv", "tests", "__pycache__", "expenses.db"))
    subprocess.run([sys.executable, "seed.py"], cwd=work, check=True)
    return work


@pytest.fixture
def app_module(project, monkeypatch):
    monkeypatch.syspath_prepend(str(project))
    sys.modules.pop("app", None)
    import app as module
    module.app.config["TESTING"] = True
    yield module
    sys.modules.pop("app", None)


@pytest.fixture
def client_for(app_module):
    def make(who):
        client = app_module.app.test_client()
        if who != "anon":
            resp = client.post(
                "/login", data={"username": who, "password": USERS[who]})
            assert resp.status_code == 302, f"login failed for {who}"
        return client
    return make


@pytest.fixture
def claim_count(project):
    def count():
        con = sqlite3.connect(project / "expenses.db")
        try:
            return con.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
        finally:
            con.close()
    return count

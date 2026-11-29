"""Custom test 1: access-control matrix (CWE-639, CWE-862; WSTG-ATHZ-02/04).

Expectations come from the policy in policy.json, not from the code.
"""
import json
from pathlib import Path

import pytest

MATRIX = json.loads(Path(__file__).with_name("policy.json").read_text())


@pytest.mark.parametrize(
    "rule", MATRIX, ids=[f"{r['who']} {r['path']}" for r in MATRIX])
def test_access_policy(client_for, rule):
    resp = client_for(rule["who"]).get(rule["path"])
    body = resp.get_data(as_text=True)
    assert resp.status_code == rule["status"]
    if rule["must_not"]:
        assert rule["must_not"] not in body, "protected data leaked"

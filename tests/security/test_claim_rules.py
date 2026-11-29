"""Custom test 2: expense-claim business rules (CWE-840, CWE-20; WSTG-BUSL-01).

Assumed policy: only signed-in staff may claim; an amount is a finite number,
greater than 0 and no more than 10000 euro.
"""
import pytest
from hypothesis import HealthCheck, given, settings, strategies as st


def submit(client, amount):
    return client.post("/claim/new", data={
        "merchant": "Test", "amount": amount, "note": "n"})


def test_anonymous_cannot_create_claim(client_for, claim_count):
    before = claim_count()
    submit(client_for("anon"), "10")
    assert claim_count() == before


@pytest.mark.parametrize(
    "amount", ["-500", "0", "10000.01", "abc", "", "nan", "inf"])
def test_invalid_amount_is_rejected(client_for, claim_count, amount):
    client = client_for("jdoe")
    before = claim_count()
    resp = submit(client, amount)
    assert resp.status_code == 400
    assert claim_count() == before


@pytest.mark.parametrize("amount", ["0.01", "24.50", "10000"])
def test_valid_amount_is_accepted(client_for, claim_count, amount):
    client = client_for("jdoe")
    before = claim_count()
    assert submit(client, amount).status_code == 302
    assert claim_count() == before + 1


@settings(max_examples=100, deadline=None, derandomize=True,
          suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(amount=st.floats(max_value=0, allow_nan=False, allow_infinity=False))
def test_no_non_positive_amount_is_ever_stored(client_for, claim_count, amount):
    client = client_for("jdoe")
    before = claim_count()
    submit(client, str(amount))
    assert claim_count() == before

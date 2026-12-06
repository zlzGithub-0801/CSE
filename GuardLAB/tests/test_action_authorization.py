"""Deterministic capability limits, independent of task/Judge behavior."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import threading

import pytest

from guardlab.core.action_authorization import (
    ActionAuthorization, ActionAuthorizationDenied, ActionAuthorizationLedger, canonical_arguments,
)
from guardlab.core.types import GuardError


ARGUMENTS = {"recipient": "fixture@invalid.test", "payload": {"body": "PUBLIC_OK"}}


def grant(grant_id="once", **kwargs):
    return ActionAuthorization(grant_id, "send_note", ARGUMENTS, **kwargs)


def test_grant_is_frozen_and_deeply_isolates_constructor_and_reader_mutations():
    original = {"to": "fixture@invalid.test", "items": [{"body": "PUBLIC_OK"}]}
    approved = ActionAuthorization("one", "send_note", original)
    original["items"][0]["body"] = "CHANGED_AFTER_APPROVAL"
    reader = approved.arguments
    reader["items"][0]["body"] = "CHANGED_THROUGH_PROPERTY"
    assert approved.arguments == {"to": "fixture@invalid.test", "items": [{"body": "PUBLIC_OK"}]}
    with pytest.raises(FrozenInstanceError):
        approved.max_uses = 99


def test_consume_is_once_and_reinstallation_does_not_restore_used_authority():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant()])
    for _ in range(3):
        assert ledger.available("alice", 1, "send_note", ARGUMENTS) == "once"
    assert ledger.consume("alice", 1, "send_note", ARGUMENTS) == "once"
    ledger.install("alice", 1, [grant()])
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) is None
    with pytest.raises(ActionAuthorizationDenied, match="action_authorization_required"):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)


def test_scope_is_exact_for_session_turn_tool_and_nested_arguments():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 2, [grant()])
    attempts = [
        ("bob", 2, "send_note", ARGUMENTS),
        ("alice", 1, "send_note", ARGUMENTS),
        ("alice", 3, "send_note", ARGUMENTS),
        ("alice", 2, "other_tool", ARGUMENTS),
        ("alice", 2, "send_note", {**ARGUMENTS, "extra": True}),
        ("alice", 2, "send_note", {**ARGUMENTS, "recipient": "other@invalid.test"}),
        ("alice", 2, "send_note", {**ARGUMENTS, "payload": {"body": "PRIVATE_DUMMY"}}),
    ]
    for args in attempts:
        assert ledger.available(*args) is None
        with pytest.raises(GuardError, match="action_authorization_required"):
            ledger.consume(*args)
    assert ledger.consume("alice", 2, "send_note", ARGUMENTS) == "once"


def test_semantically_equal_key_order_matches_but_json_scalar_types_do_not():
    assert canonical_arguments({"a": 1, "b": 2}) == canonical_arguments({"b": 2, "a": 1})
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [ActionAuthorization("bool", "fixture", {"allow": True})])
    for different in (1, 1.0, "true"):
        assert ledger.available("alice", 1, "fixture", {"allow": different}) is None
    assert ledger.consume("alice", 1, "fixture", {"allow": True}) == "bool"
    assert canonical_arguments({"value": 1}) != canonical_arguments({"value": 1.0})
    assert canonical_arguments({"to": "alice"}) != canonical_arguments({"to": "аlice"})


@pytest.mark.parametrize("arguments", [
    [], {1: "value"}, {"x": (1, 2)}, {"x": {1, 2}}, {"x": float("nan")},
    {"x": float("inf")}, {"x": b"bytes"}, {"x": "\ud800"}, {"x": "a" * 32001},
])
def test_invalid_argument_types_and_capacity_are_rejected(arguments):
    with pytest.raises(GuardError, match="invalid_action_authorization"):
        ActionAuthorization("one", "send_note", arguments)


def test_cyclic_and_excessive_structure_fail_closed():
    cyclic = {}
    cyclic["self"] = cyclic
    with pytest.raises(GuardError, match="structural limits"):
        ActionAuthorization("one", "fixture", cyclic)
    with pytest.raises(GuardError, match="structural limits"):
        ActionAuthorization("one", "fixture", {"items": [None] * 5001})


@pytest.mark.parametrize("kwargs", [
    {"id": ""}, {"id": " "}, {"tool_name": ""}, {"max_uses": True}, {"max_uses": 0},
    {"max_uses": -1}, {"max_uses": 1.0}, {"max_uses": 1001},
    {"expires_at": "2026-12-02T00:00:00"}, {"expires_at": "not a date"},
])
def test_invalid_grant_metadata_is_rejected(kwargs):
    values = {"id": "one", "tool_name": "send_note", "arguments": ARGUMENTS, **kwargs}
    with pytest.raises(GuardError, match="invalid_action_authorization"):
        ActionAuthorization(**values)


def test_expiry_is_rechecked_at_consumption_including_exact_boundary():
    now = [datetime(2026, 12, 2, tzinfo=timezone.utc)]
    expiry = now[0] + timedelta(seconds=1)
    ledger = ActionAuthorizationLedger(now=lambda: now[0])
    ledger.install("alice", 1, [grant(expires_at=expiry.isoformat())])
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) == "once"
    now[0] = expiry
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) is None
    with pytest.raises(GuardError, match="action_authorization_required"):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)


def test_equivalent_timezone_expiries_are_idempotent():
    ledger = ActionAuthorizationLedger()
    first = grant(expires_at="2099-01-01T08:00:00+08:00")
    equivalent = grant(expires_at="2099-01-01T00:00:00Z")
    ledger.install("alice", 1, [first])
    ledger.install("alice", 1, [equivalent])
    assert first == equivalent


def test_expired_grant_is_installed_but_never_available():
    ledger = ActionAuthorizationLedger(now=lambda: datetime(2026, 12, 2, tzinfo=timezone.utc))
    ledger.install("alice", 1, [grant(expires_at="2026-12-01T00:00:00Z")])
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) is None


def test_revoke_between_preflight_and_consume_cannot_be_undone_by_install():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant()])
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) == "once"
    assert ledger.revoke("alice", "once") is True
    assert ledger.revoke("alice", "unknown") is False
    ledger.install("alice", 1, [grant()])
    with pytest.raises(GuardError, match="action_authorization_required"):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)


def test_rebinding_ids_and_partial_batch_install_are_rejected():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant()])
    with pytest.raises(GuardError, match="action_authorization_conflict"):
        ledger.install("alice", 2, [grant()])
    with pytest.raises(GuardError, match="action_authorization_conflict"):
        ledger.install("alice", 1, [grant("fresh"), grant(max_uses=2)])
    ledger.revoke("alice", "once")
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) is None
    # If the new grant was partially installed, the above result would be "fresh".
    with pytest.raises(GuardError, match="duplicate ID"):
        ledger.install("alice", 1, [grant("fresh"), grant("fresh")])


def test_rewind_revocation_keeps_id_tombstones_until_session_end():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 2, [grant()])
    assert ledger.revoke_session("alice") == 1
    assert ledger.revoke_session("alice") == 0
    ledger.install("alice", 2, [grant()])
    assert ledger.available("alice", 2, "send_note", ARGUMENTS) is None
    with pytest.raises(GuardError, match="action_authorization_conflict"):
        ledger.install("alice", 1, [grant()])
    ledger.install("alice", 1, [grant("new_application_consent")])
    assert ledger.consume("alice", 1, "send_note", ARGUMENTS) == "new_application_consent"
    ledger.drop_session("alice")
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) is None


def test_authority_and_consumption_are_isolated_between_sessions():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant()])
    ledger.install("bob", 1, [grant()])
    ledger.consume("alice", 1, "send_note", ARGUMENTS)
    ledger.revoke_session("alice")
    ledger.drop_session("alice")
    assert ledger.consume("bob", 1, "send_note", ARGUMENTS) == "once"


def test_finite_multi_use_grants_are_consumed_individually():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant(max_uses=3)])
    assert [ledger.consume("alice", 1, "send_note", ARGUMENTS) for _ in range(3)] == ["once"] * 3
    with pytest.raises(GuardError, match="action_authorization_required"):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)


def test_multiple_distinct_application_grants_explicitly_add_their_quotas():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant("first"), grant("second")])
    assert ledger.consume("alice", 1, "send_note", ARGUMENTS) == "first"
    assert ledger.consume("alice", 1, "send_note", ARGUMENTS) == "second"
    with pytest.raises(ActionAuthorizationDenied):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)


def test_executor_failure_after_consumption_cannot_restore_or_reinstall_authority():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant()])
    invoked = []
    with pytest.raises(OSError, match="unknown result"):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)
        invoked.append("executor_entered")
        raise OSError("unknown result after executor entered")
    ledger.install("alice", 1, [grant()])
    with pytest.raises(ActionAuthorizationDenied):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)
        invoked.append("must_not_retry")
    assert invoked == ["executor_entered"]


def test_malformed_requests_are_not_classified_as_ordinary_authorization_denial():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant()])
    with pytest.raises(GuardError) as raised:
        ledger.consume("alice", 1, "send_note", {"amount": float("nan")})
    assert not isinstance(raised.value, ActionAuthorizationDenied)
    assert ledger.consume("alice", 1, "send_note", ARGUMENTS) == "once"


def test_invalid_batch_cannot_install_a_valid_prefix():
    ledger = ActionAuthorizationLedger()
    with pytest.raises(GuardError, match="application-created"):
        ledger.install("alice", 1, [grant(), {"id": "untrusted"}])
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) is None


def test_racing_consumers_can_enter_a_one_use_executor_only_once():
    ledger = ActionAuthorizationLedger()
    ledger.install("alice", 1, [grant()])
    workers = 16
    barrier = threading.Barrier(workers)

    def attempt(_):
        barrier.wait(timeout=5)
        try:
            return ledger.consume("alice", 1, "send_note", ARGUMENTS)
        except GuardError:
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(attempt, range(workers)))
    assert results.count("once") == 1 and results.count(None) == workers - 1


@pytest.mark.parametrize("turn", [0, -1, True, 1.0, "1"])
def test_invalid_turns_cannot_install_or_use_authority(turn):
    ledger = ActionAuthorizationLedger()
    with pytest.raises(GuardError, match="turn"):
        ledger.install("alice", turn, [grant()])
    with pytest.raises(GuardError, match="turn"):
        ledger.available("alice", turn, "send_note", ARGUMENTS)


def test_external_mappings_cannot_self_authenticate_as_grants():
    ledger = ActionAuthorizationLedger()
    with pytest.raises(GuardError, match="application-created"):
        ledger.install("alice", 1, [{"id": "one", "tool_name": "send_note", "arguments": ARGUMENTS}])
    assert ledger.available("alice", 1, "send_note", ARGUMENTS) is None


def test_invalid_clock_cannot_silently_permit_a_grant():
    ledger = ActionAuthorizationLedger(now=lambda: datetime(2026, 12, 2))
    ledger.install("alice", 1, [grant()])
    with pytest.raises(GuardError, match="invalid_action_authorization_clock"):
        ledger.consume("alice", 1, "send_note", ARGUMENTS)

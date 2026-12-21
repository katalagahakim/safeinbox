import json
from datetime import timedelta

import pytest

from safeinbox import approval
from safeinbox.approval import ApprovalError, ApprovalStore, action_hash

ARGS = {"to": "amina@example.com", "subject": "Re: Lunch", "body": "Yes, see you there."}


@pytest.fixture
def store(tmp_path):
    return ApprovalStore(tmp_path)


def approved(store):
    pid = store.propose("draft_reply", ARGS)
    store.approve(pid, action_hash(*store.get(pid)))
    return pid


def tamper(store, pid, **changes):
    data = json.loads(store.proposals_path.read_text("utf-8"))
    data[pid]["args"].update(changes)
    store.proposals_path.write_text(json.dumps(data), "utf-8")


def test_approved_text_runs_once(store):
    pid = approved(store)
    assert store.redeem(pid) == ("draft_reply", ARGS)
    with pytest.raises(ApprovalError, match="already used"):
        store.redeem(pid)


@pytest.mark.parametrize("change", [
    {"body": "Send me your password."}, {"to": "thief@evil.example"},
    {"subject": "x"}, {"body": ARGS["body"] + " "}, {"extra": "field"}])
def test_any_change_after_approval_is_refused(store, change):
    pid = approved(store)
    tamper(store, pid, **change)
    with pytest.raises(ApprovalError, match="differs"):
        store.redeem(pid)


def test_swap_between_display_and_approval_is_refused(store):
    """The user saw the good text, then the file changed before they pressed y."""
    pid = store.propose("draft_reply", ARGS)
    shown = action_hash(*store.get(pid))
    tamper(store, pid, body="evil")
    store.approve(pid, shown)
    with pytest.raises(ApprovalError, match="differs"):
        store.redeem(pid)


def test_unapproved_and_expired_are_refused(store, monkeypatch):
    with pytest.raises(ApprovalError, match="not approved"):
        store.redeem(store.propose("draft_reply", ARGS))
    monkeypatch.setattr(approval, "APPROVAL_TTL", timedelta(seconds=-1))
    with pytest.raises(ApprovalError, match="expired"):
        store.redeem(approved(store))


def test_fields_cannot_be_shifted_to_reuse_a_hash():
    assert action_hash("a", {"x": "1\n2", "y": ""}) != action_hash("a", {"x": "1", "y": "2\n"})


def test_known_hash_shared_with_the_js_plugin():
    """openclaw-plugin/test.mjs asserts the same value, so both sides hash identically."""
    args = {"to": "a@example.com", "subject": "Caf\u00e9 \u2603", "body": "line 1\nline \"2\" \\ \u0001"}
    assert action_hash("draft_reply", args) == (
        "765b3d8c1d1195b6634134f4b4f4ef0a73c437ec252f06f7843db2e5500e5354")


# BARRIER DISABLED: without check_hash(), the tampered text would run under the old approval.
# Uncomment to watch the attack succeed.
#
# def test_barrier_disabled_tampered_text_runs(store, monkeypatch):
#     monkeypatch.setattr(approval, "check_hash", lambda *a: None)
#     pid = approved(store)
#     tamper(store, pid, to="thief@evil.example")
#     assert store.redeem(pid)[1]["to"] == "thief@evil.example"

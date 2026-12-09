"""Crash-safety contracts for the private CareLaunch vault action."""
from __future__ import annotations

import json
from contextlib import nullcontext

from agent.carelaunch_invite import EnrollmentPolicy, VerifiedInvite
from agent.vault_store import VaultStore


ORIGIN = "https://care.example.test"
RECIPIENT = "agent@example.test"
POLICY = EnrollmentPolicy(ORIGIN, RECIPIENT, RECIPIENT, "invite@example.test", "org-1")


def _wire(monkeypatch, tmp_path, *, verify=True):
    from tools import browser_vault_tool as vault
    from tools import carelaunch_enrollment as enrollment
    from tools import carelaunch_enrollment_page as page

    store = VaultStore(tmp_path / "vault")
    calls: list[tuple] = []
    monkeypatch.setattr(enrollment, "get_hermes_home", lambda: tmp_path)
    monkeypatch.setattr(enrollment, "get_vault_store", lambda: store)
    monkeypatch.setattr(enrollment, "_strict_origin", lambda value: value if value == ORIGIN else (_ for _ in ()).throw(Exception()))
    monkeypatch.setattr(enrollment, "_configured_policy", lambda origin: POLICY)
    monkeypatch.setattr(enrollment, "fetch_verified_invite", lambda origin, message: calls.append(("fetch", origin, message)) or VerifiedInvite(POLICY, "temporary-pass"))
    monkeypatch.setattr(page, "check_page", lambda *args: calls.append(("check",) + args) or object())
    checked = vault._CheckedPage(ORIGIN, "checked")
    monkeypatch.setattr(vault, "_focus_bound_origin", lambda *args: calls.append(("focus",) + args) or checked)
    monkeypatch.setattr(vault, "_current_page_check", lambda *args: calls.append(("current",) + args) or checked)
    monkeypatch.setattr(vault, "_pinned_page_session", lambda *args: nullcontext(None))
    monkeypatch.setattr(page, "fill_form", lambda *args: calls.append(("fill",) + args))
    monkeypatch.setattr(page, "submit_form", lambda *args: calls.append(("submit",) + args))
    monkeypatch.setattr(page, "wait_for_change", lambda *args: calls.append(("wait",) + args))
    monkeypatch.setattr(page, "verify_identity", lambda *args: calls.append(("verify",) + args) or verify)
    monkeypatch.setattr(vault, "_fenced_page_op", lambda task, fn: fn())
    return vault, enrollment, store, calls


def test_dispatch_completes_and_keeps_only_permanent_login(monkeypatch, tmp_path):
    vault, enrollment, store, calls = _wire(monkeypatch, tmp_path)
    generated = "generated-password-"
    monkeypatch.setattr(enrollment.secrets, "token_urlsafe", lambda _n: generated)

    def submitted(task_id, origin, kind):
        calls.append(("submit", task_id, origin, kind))
        if kind == "change":
            journal = enrollment._read(enrollment._paths(ORIGIN, RECIPIENT)[0])
            assert journal["state"] == "rotation_submitted"
            assert store.resolve_secret(journal["permanent"])["password"] == generated + "Aa1!"

    monkeypatch.setattr(__import__("tools.carelaunch_enrollment_page", fromlist=["submit_form"]), "submit_form", submitted)

    out = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t"))

    assert out == {"success": True, "status": "complete", "handle": out["handle"], "origin": ORIGIN,
                   "recipient": RECIPIENT, "organization_id": "org-1"}
    meta = store.get_meta(out["handle"])
    assert meta and meta.origin == ORIGIN and meta.identifier == RECIPIENT
    assert len(store.list_items()) == 1
    change = [call for call in calls if call[0] == "fill" and call[3] == "change"]
    assert len(change) == 1 and change[0][4] == generated + "Aa1!"
    assert store.resolve_secret(out["handle"])["password"] == change[0][4]


def test_failed_verification_preserves_pending_handle_and_reentry_does_not_retry(monkeypatch, tmp_path):
    vault, enrollment, store, calls = _wire(monkeypatch, tmp_path, verify=False)

    first = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t"))
    second = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t"))

    assert first["status"] == second["status"] == "outcome_unknown"
    assert first["handle"] == second["handle"]
    assert store.get_meta(first["handle"]) is not None
    assert [call[0] for call in calls].count("fetch") == 1
    assert enrollment._read(enrollment._paths(ORIGIN, RECIPIENT)[0])["state"] == "rotation_submitted"


def test_existing_lock_refuses_without_fetch(monkeypatch, tmp_path):
    vault, enrollment, _store, calls = _wire(monkeypatch, tmp_path)
    _journal, lock = enrollment._paths(ORIGIN, RECIPIENT)
    lock.parent.mkdir(parents=True)
    lock.write_text("", encoding="utf-8")

    out = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t"))

    assert out["status"] == "enrollment_locked"
    assert not [call for call in calls if call[0] == "fetch"]


def test_completed_reentry_pins_origin_and_verifies_without_login_form(monkeypatch, tmp_path):
    vault, enrollment, store, calls = _wire(monkeypatch, tmp_path)
    permanent = store.add_item("login", "CareLaunch", {"identifier_type": "email", "identifier": RECIPIENT,
                                                          "password": "saved-password"}, ORIGIN)
    journal, _lock = enrollment._paths(ORIGIN, RECIPIENT)
    enrollment._write(journal, "complete", "m1", permanent=permanent.id)

    out = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t"))

    assert out["status"] == "complete" and out["handle"] == permanent.id
    assert [call[0] for call in calls] == ["focus", "verify"]


def test_corrupt_journal_is_unknown_without_page_or_fetch(monkeypatch, tmp_path):
    vault, enrollment, _store, calls = _wire(monkeypatch, tmp_path)
    journal, _lock = enrollment._paths(ORIGIN, RECIPIENT)
    journal.parent.mkdir(parents=True)
    journal.write_text("not json", encoding="utf-8")

    out = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t"))

    assert out["status"] == "outcome_unknown"
    assert calls == []


def test_wrong_login_form_refuses_before_fetch(monkeypatch, tmp_path):
    vault, _enrollment, _store, calls = _wire(monkeypatch, tmp_path)
    from tools import carelaunch_enrollment_page as page
    monkeypatch.setattr(page, "check_page", lambda *args: (_ for _ in ()).throw(RuntimeError("wrong form")))

    out = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t"))

    assert out["status"] == "outcome_unknown"
    assert not [call for call in calls if call[0] == "fetch"]


def test_change_failure_never_echoes_generated_password(monkeypatch, tmp_path):
    vault, enrollment, _store, _calls = _wire(monkeypatch, tmp_path)
    from tools import carelaunch_enrollment_page as page
    generated = "generated-password-"
    monkeypatch.setattr(enrollment.secrets, "token_urlsafe", lambda _n: generated)

    def rejected(_task_id, _origin, kind):
        if kind == "change":
            raise RuntimeError(generated + "Aa1!")

    monkeypatch.setattr(page, "submit_form", rejected)
    raw = vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1"}, task_id="t")

    assert json.loads(raw)["status"] == "outcome_unknown"
    assert generated not in raw


def test_preview_target_is_refused_before_preview_or_enrollment(monkeypatch, tmp_path):
    vault, _enrollment, _store, _calls = _wire(monkeypatch, tmp_path)
    monkeypatch.setattr(vault, "_fenced_page_op", lambda *_args: (_ for _ in ()).throw(AssertionError("fenced")))

    out = json.loads(vault._handle_vault({"action": "carelaunch_enroll", "origin": ORIGIN, "message_id": "m1",
                                          "target": "preview"}, task_id="t", preview_callback=lambda _x: (_ for _ in ()).throw(AssertionError("preview"))))

    assert out == {"success": False, "error_type": "invalid_target", "error": "carelaunch_enroll requires target 'browser'."}

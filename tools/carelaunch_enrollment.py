"""Crash-safe, policy-bound CareLaunch invitation enrollment."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from agent.carelaunch_invite import EnrollmentRefused, _configured_policy, _strict_origin, fetch_verified_invite
from agent.redact import register_vault_redaction_value
from agent.vault_store import get_vault_store
from hermes_constants import get_hermes_home
from tools import browser_vault_tool as v
from tools import carelaunch_enrollment_page as page
from utils import atomic_json_write


def _result(status: str, *, handle: str = "", policy: Any = None, success: bool = False) -> str:
    out: dict[str, Any] = {"success": success, "status": status}
    if handle:
        out["handle"] = handle
    if policy is not None:
        out.update(origin=policy.origin, recipient=policy.recipient, organization_id=policy.organization_id)
    return json.dumps(out)


def _paths(origin: str, recipient: str) -> tuple[Path, Path]:
    digest = hashlib.sha256((origin + recipient).encode("utf-8")).hexdigest()
    directory = Path(get_hermes_home()) / "vault" / "carelaunch-enrollment"
    return directory / f"{digest}.json", directory / f"{digest}.lock"


def _read(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _write(path: Path, state: str, message_id: str, temporary: str = "", permanent: str = "") -> None:
    data = {"state": state, "message_id": message_id}
    if temporary:
        data["temporary"] = temporary
    if permanent:
        data["permanent"] = permanent
    atomic_json_write(path, data, mode=0o600, fsync_dir=True)


def _valid_handle(store: Any, handle: Any, policy: Any) -> str:
    if not isinstance(handle, str) or not handle:
        return ""
    try:
        meta = store.get_meta(handle)
    except Exception:  # health: allow BLE001 -- encrypted-store/provider errors must not reach the model
        return ""
    if meta and meta.kind == "login" and meta.origin == policy.origin and meta.identifier == policy.recipient:
        return handle
    return ""


def _unknown(store: Any, journal: dict[str, Any] | None, policy: Any) -> str:
    handle = _valid_handle(store, (journal or {}).get("permanent"), policy)
    if not handle:
        handle = _valid_handle(store, (journal or {}).get("temporary"), policy)
    return _result("outcome_unknown", handle=handle, policy=policy)


def _has_existing_login(store: Any, policy: Any) -> bool:
    try:
        return any(item.kind == "login" and item.origin == policy.origin and item.identifier == policy.recipient
                   for item in store.list_items())
    except Exception:  # health: allow BLE001 -- storage failure is a refusal, never a guessed overwrite
        return True


def _lock(path: Path) -> int | None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    try:
        return os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return None


def run_enrollment(origin: str, message_id: str, task_id: str) -> str:
    """Enroll exactly one configured invite; all failures are safe, typed results."""
    policy = None
    try:
        canonical_origin = _strict_origin(origin)
        policy = _configured_policy(canonical_origin)  # Immutable policy snapshot for this operation.
        store = get_vault_store()
        journal_path, lock_path = _paths(policy.origin, policy.recipient)
        journal = _read(journal_path)
        # A present-but-unreadable journal is evidence of an interrupted operation, never a fresh start.
        if journal is None and journal_path.exists():
            return _unknown(store, None, policy)
        if journal is not None:
            if journal.get("state") == "complete":
                handle = _valid_handle(store, journal.get("permanent"), policy)
                if not handle:
                    return _result("needs_saved_login", policy=policy)
                checked = v._focus_bound_origin(task_id, policy.origin, "") or v._current_page_check(task_id)
                if checked is not None and checked.origin == policy.origin:
                    with v._pinned_page_session(task_id, checked) as moved:
                        if moved is None and page.verify_identity(task_id, policy):
                            return _result("complete", handle=handle, policy=policy, success=True)
                return _result("needs_saved_login", handle=handle, policy=policy)
            return _unknown(store, journal, policy)
        if _has_existing_login(store, policy):
            return _result("needs_saved_login", policy=policy)
        lock_fd = _lock(lock_path)
        if lock_fd is None:
            return _result("enrollment_locked", policy=policy)
        try:
            # A journal created by another process before its crash is never resumed blindly.
            journal = _read(journal_path)
            if journal is not None or journal_path.exists():
                return _unknown(store, journal, policy)
            # Fresh enrollment alone requires the exact login form; recovery only needs the authenticated page.
            checked = page.check_page(task_id, policy.origin, "login")
            invite = fetch_verified_invite(policy.origin, message_id)
            if invite.policy != policy:
                return _result("policy_refused", policy=policy)
            _write(journal_path, "preparing", message_id)
            temporary = store.add_item("login", "CareLaunch temporary", {
                "identifier_type": "email", "identifier": policy.recipient, "password": invite.password}, policy.origin)
            _write(journal_path, "preparing", message_id, temporary=temporary.id)
            with v._pinned_page_session(task_id, checked) as moved:
                if moved is not None:
                    return _unknown(store, _read(journal_path), policy)
                page.fill_form(task_id, policy.origin, "login", invite.password, policy.recipient)
                _write(journal_path, "temp_submitted", message_id, temporary=temporary.id)
                page.submit_form(task_id, policy.origin, "login")
                page.wait_for_change(task_id, policy.origin)
                _write(journal_path, "rotation_preparing", message_id, temporary=temporary.id)
                password = secrets.token_urlsafe(24) + "Aa1!"
                register_vault_redaction_value(password)
                permanent = store.add_item("login", "CareLaunch", {
                    "identifier_type": "email", "identifier": policy.recipient, "password": password}, policy.origin)
                _write(journal_path, "rotation_preparing", message_id, temporary=temporary.id, permanent=permanent.id)
                page.fill_form(task_id, policy.origin, "change", password)
                _write(journal_path, "rotation_submitted", message_id, temporary=temporary.id, permanent=permanent.id)
                page.submit_form(task_id, policy.origin, "change")
                if not page.verify_identity(task_id, policy):
                    return _unknown(store, _read(journal_path), policy)
            _write(journal_path, "complete", message_id, temporary=temporary.id, permanent=permanent.id)
            store.remove_item(temporary.id)
            return _result("complete", handle=permanent.id, policy=policy, success=True)
        finally:
            os.close(lock_fd)
            try:
                lock_path.unlink()
            except OSError:
                pass
    except EnrollmentRefused as exc:
        if policy is None:
            return _result(exc.reason)
        try:
            return _unknown(get_vault_store(), _read(_paths(policy.origin, policy.recipient)[0]), policy)
        except Exception:  # health: allow BLE001 -- recovery-store errors must remain secret-free
            return _result(exc.reason, policy=policy)
    except Exception:  # health: allow BLE001 -- providers/pages/store errors can carry credentials; fixed result only
        if policy is None:
            return _result("enrollment_refused")
        try:
            return _unknown(get_vault_store(), _read(_paths(policy.origin, policy.recipient)[0]), policy)
        except Exception:  # health: allow BLE001 -- recovery-store errors must remain secret-free
            return _result("outcome_unknown", policy=policy)

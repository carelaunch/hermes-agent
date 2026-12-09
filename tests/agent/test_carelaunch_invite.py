"""Contracts for the internal, fail-closed CareLaunch invitation verifier."""
from __future__ import annotations

import json
import traceback
from datetime import UTC, datetime
from urllib.error import HTTPError, URLError
from urllib.parse import quote

import pytest

from agent.carelaunch_invite import EnrollmentRefused, fetch_verified_invite

ORIGIN = "https://care.example.test"
RECIPIENT = "agent@example.test"
SENDER = "invites@care.example.test"
PASSWORD = "temporary-password-9"


def _html(cta: str = f"{ORIGIN}/userlogin") -> str:
    return (f"<p>Email</p><p>{RECIPIENT}</p><p>Temporary Password</p><p>{PASSWORD}</p>"
            f'<a href="{cta}">Sign In</a>')


def _message(**changes):
    message = {
        "message_id": "message-1", "inbox_id": RECIPIENT, "from": f"CareLaunch <{SENDER}>",
        "to": [RECIPIENT], "cc": [], "bcc": [], "labels": ["received"],
        "timestamp": datetime.now(UTC).isoformat(), "html": _html(),
        "authentication_results": {"dkim": "pass", "dmarc": "pass", "dmarc_domain": "care.example.test"},
    }
    message.update(changes)
    return message


@pytest.fixture()
def configured_home(tmp_path, monkeypatch):
    config = {"vault": {"carelaunch_enrollment": {"enabled": True, "accounts": {
        ORIGIN: {"inbox_id": RECIPIENT, "recipient": RECIPIENT, "sender": SENDER, "organization_id": "org-1"},
    }}}}
    (tmp_path / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    return tmp_path


def _stub(monkeypatch, message):
    import agent.carelaunch_invite as invites

    monkeypatch.setattr(invites, "get_secret", lambda name: "fixture-api-key")
    monkeypatch.setattr(invites, "_request_json", lambda url, key: message)


@pytest.mark.parametrize("cta", [
    f"{ORIGIN}/userlogin",
    "https://abc123.r.us-east-1.awstrack.me/L0/https:%2F%2Fcare.example.test%2Fuserlogin/1/message/tracking",
])
def test_accepts_tracked_or_direct_template_using_real_config_loader(configured_home, monkeypatch, cta):
    _stub(monkeypatch, _message(html=_html(cta)))

    invite = fetch_verified_invite(ORIGIN, "message-1")

    assert invite.policy.organization_id == "org-1"
    assert invite.password == PASSWORD
    assert PASSWORD not in repr(invite)


@pytest.mark.parametrize("change,reason", [
    ({"message_id": "another-message"}, "message_mismatch"),
    ({"authentication_results": {"dkim": "fail", "dmarc": "pass", "dmarc_domain": "care.example.test"}}, "authentication_refused"),
    ({"authentication_results": {"dkim": "pass", "dmarc": "pass", "dmarc_domain": "else.example.test"}}, "authentication_refused"),
    ({"to": ["else@example.test"]}, "address_mismatch"),
    ({"html": _html().replace(PASSWORD, f"{PASSWORD}</p><p>{PASSWORD}")}, "template_refused"),
    ({"html": _html("https://user:password@care.example.test/userlogin")}, "template_refused"),
    ({"html": _html().replace("<p>Email</p>", "<p>Email</p><p>Email</p>")}, "template_refused"),
    ({"headers": {"Authentication-Results": "dkim=pass; dmarc=pass"}, "authentication_results": {}}, "authentication_refused"),
    ({"timestamp": "2999-01-01T00:00:00+00:00"}, "timestamp_refused"),
    ({"timestamp": "2000-01-01T00:00:00+00:00"}, "timestamp_refused"),
])
def test_provider_and_template_failures_are_closed(configured_home, monkeypatch, change, reason):
    _stub(monkeypatch, _message(**change))

    with pytest.raises(EnrollmentRefused) as raised:
        fetch_verified_invite(ORIGIN, "message-1")

    assert raised.value.reason == reason
    assert PASSWORD not in str(raised.value)
    assert PASSWORD not in repr(raised.value)


def test_wrong_origin_is_refused_before_fetch(configured_home, monkeypatch):
    called = []
    _stub(monkeypatch, _message())
    monkeypatch.setattr("agent.carelaunch_invite._request_json", lambda *args: called.append(args))

    with pytest.raises(EnrollmentRefused) as raised:
        fetch_verified_invite("https://other.example.test", "message-1")

    assert raised.value.reason == "configuration_refused"
    assert not called


@pytest.mark.parametrize("origin", ["HTTPS://care.example.test", f"{ORIGIN}/", f"{ORIGIN}/UserLogin"])
def test_noncanonical_origin_is_refused_before_fetch(configured_home, monkeypatch, origin):
    _stub(monkeypatch, _message())

    with pytest.raises(EnrollmentRefused) as raised:
        fetch_verified_invite(origin, "message-1")

    assert raised.value.reason == "invalid_origin"


@pytest.mark.parametrize("enrollment", [None, {"enabled": False, "accounts": {}}])
def test_missing_or_default_off_policy_is_refused(tmp_path, monkeypatch, enrollment):
    config = {"vault": {}}
    if enrollment is not None:
        config["vault"]["carelaunch_enrollment"] = enrollment
    (tmp_path / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))

    with pytest.raises(EnrollmentRefused) as raised:
        fetch_verified_invite(ORIGIN, "message-1")

    assert raised.value.reason == "configuration_refused"


class _Response:
    status = 200

    def __init__(self, payload=b"{}", *, final_url=None, content_length=None):
        self.headers = {} if content_length is None else {"Content-Length": content_length}
        self._payload = payload
        self._final_url = final_url
        self.read_size = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def geturl(self):
        return self._final_url or self._request.full_url

    def read(self, size):
        self.read_size = size
        return self._payload


class _Opener:
    def __init__(self, result):
        self._result = result
        self.request = None

    def open(self, request, timeout):
        self.request = request
        if isinstance(self._result, Exception):
            raise self._result
        self._result._request = request
        return self._result


def test_request_uses_fixed_endpoint_and_quotes_identifiers(configured_home, monkeypatch):
    import agent.carelaunch_invite as invites

    inbox, message_id = "agent+care@example.test", "<message/with space@example.test>"
    config = {"vault": {"carelaunch_enrollment": {"enabled": True, "accounts": {
        ORIGIN: {"inbox_id": inbox, "recipient": inbox, "sender": SENDER, "organization_id": "org-1"},
    }}}}
    (configured_home / "config.yaml").write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setattr(invites, "get_secret", lambda name: "fixture-api-key")
    response = _Response(json.dumps(_message(message_id=message_id, inbox_id=inbox, to=[inbox], html=_html().replace(RECIPIENT, inbox))).encode())
    opener = _Opener(response)
    monkeypatch.setattr(invites, "build_opener", lambda *handlers: opener)

    invite = fetch_verified_invite(ORIGIN, message_id)

    assert invite.password == PASSWORD
    assert opener.request.full_url == f"https://api.agentmail.to/v0/inboxes/{quote(inbox, safe='')}/messages/{quote(message_id, safe='')}"
    assert opener.request.get_header("Authorization") == "Bearer fixture-api-key"


@pytest.mark.parametrize("result", [
    _Response(final_url="https://redirected.invalid"),
    _Response(b"x" * 1_000_001),
    HTTPError("https://fixture-api-key.invalid/temporary-password-9", 500, "temporary-password-9", None, None),
    URLError("temporary-password-9 fixture-api-key"),
])
def test_transport_failures_are_safe_and_exercise_request_json(monkeypatch, result):
    import agent.carelaunch_invite as invites

    opener = _Opener(result)
    seen_handlers = []
    monkeypatch.setattr(invites, "build_opener", lambda *handlers: (seen_handlers.extend(handlers), opener)[1])

    with pytest.raises(EnrollmentRefused) as raised:
        invites._request_json("https://api.agentmail.to/v0/inboxes/test/messages/test", "fixture-api-key")

    assert raised.value.reason == "transport_refused"
    assert "fixture-api-key" not in str(raised.value)
    assert "fixture-api-key" not in repr(raised.value)
    assert PASSWORD not in "".join(traceback.format_exception(raised.type, raised.value, raised.tb))
    assert raised.value.__cause__ is None and raised.value.__suppress_context__
    assert seen_handlers[0]().redirect_request(None, None, 302, "Found", None, "https://redirected.invalid") is None
    if isinstance(result, _Response) and len(result._payload) > 2:
        assert result.read_size == invites._MAX_RESPONSE_BYTES + 1

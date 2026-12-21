"""Fail-closed internal verification for a configured CareLaunch invitation."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import getaddresses
from html.parser import HTMLParser
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from agent.secret_scope import get_secret
from agent.vault_store import VaultError, normalize_origin

_API_ROOT = "https://api.agentmail.to/v0/inboxes"
_MAX_RESPONSE_BYTES = 1_000_000
_TIMEOUT_SECONDS = 10
_TRACKING_HOST = re.compile(r"^[a-z0-9]+\.r\.us-east-1\.awstrack\.me$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class EnrollmentRefused(Exception):
    """A safe, fixed diagnostic for an invitation that cannot be trusted."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class EnrollmentPolicy:
    origin: str
    inbox_id: str
    recipient: str
    sender: str
    organization_id: str


@dataclass(frozen=True, repr=False)
class VerifiedInvite:
    policy: EnrollmentPolicy
    password: str = field(repr=False)


def _refuse(reason: str) -> None:
    raise EnrollmentRefused(reason) from None


def _strict_origin(value: Any) -> str:
    if not isinstance(value, str) or value != value.strip():
        _refuse("invalid_origin")
    try:
        parsed, normalized = urlsplit(value), normalize_origin(value)
    except (ValueError, VaultError):
        _refuse("invalid_origin")
    if (parsed.scheme != "https" or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment or parsed.path not in ("", "/") or value != normalized):
        _refuse("invalid_origin")
    return normalized


def _configured_policy(origin: str) -> EnrollmentPolicy:
    from hermes_cli.config import load_config_readonly

    vault = load_config_readonly().get("vault")
    enrollment = vault.get("carelaunch_enrollment") if isinstance(vault, dict) else None
    if not isinstance(enrollment, dict) or set(enrollment) != {"enabled", "accounts"}:
        _refuse("configuration_refused")
    if enrollment["enabled"] is not True or not isinstance(enrollment["accounts"], dict):
        _refuse("configuration_refused")
    account = enrollment["accounts"].get(origin)
    required = {"inbox_id", "recipient", "sender", "organization_id"}
    if not isinstance(account, dict) or set(account) != required:
        _refuse("configuration_refused")
    if not all(isinstance(account[k], str) and account[k] and account[k] == account[k].strip() for k in required):
        _refuse("configuration_refused")
    if account["inbox_id"] != account["recipient"]:
        _refuse("configuration_refused")
    addresses = getaddresses([account["recipient"], account["sender"]])
    if len(addresses) != 2 or any(name or address != source for (name, address), source in zip(addresses, (account["recipient"], account["sender"]))):
        _refuse("configuration_refused")
    return EnrollmentPolicy(origin, account["inbox_id"], account["recipient"], account["sender"], account["organization_id"])


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _request_json(url: str, api_key: str) -> dict[str, Any]:
    request = Request(url, headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"})
    try:
        with build_opener(_NoRedirect).open(request, timeout=_TIMEOUT_SECONDS) as response:
            if response.status != 200 or response.geturl() != url:
                _refuse("transport_refused")
            length = response.headers.get("Content-Length")
            if length is not None and (not length.isdigit() or int(length) > _MAX_RESPONSE_BYTES):
                _refuse("transport_refused")
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
    except (HTTPError, URLError, OSError, ValueError):
        _refuse("transport_refused")
    if len(raw) > _MAX_RESPONSE_BYTES:
        _refuse("transport_refused")
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError, UnicodeDecodeError):
        _refuse("provider_refused")
    if not isinstance(parsed, dict):
        _refuse("provider_refused")
    return parsed


def _addresses(value: Any) -> list[tuple[str, str]]:
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        _refuse("provider_refused")
    return getaddresses(items)


def _parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str):
        _refuse("provider_refused")
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        _refuse("provider_refused")
    if timestamp.tzinfo is None:
        _refuse("provider_refused")
    return timestamp.astimezone(UTC)


def _verify_message(message: dict[str, Any], policy: EnrollmentPolicy, message_id: str) -> str:
    if message.get("message_id") != message_id or message.get("inbox_id") != policy.inbox_id:
        _refuse("message_mismatch")
    sender, recipient = _addresses(message.get("from")), _addresses(message.get("to"))
    if [address for _, address in sender] != [policy.sender] or [address for _, address in recipient] != [policy.recipient]:
        _refuse("address_mismatch")
    if message.get("cc") not in (None, [], "") or message.get("bcc") not in (None, [], ""):
        _refuse("address_mismatch")
    labels = message.get("labels")
    if not isinstance(labels, list) or any(not isinstance(label, str) for label in labels):
        _refuse("provider_refused")
    if "received" not in {label.lower() for label in labels} or {label.lower() for label in labels} & {"unauthenticated", "spam", "trash"}:
        _refuse("message_refused")
    auth, domain = message.get("authentication_results"), policy.sender.rsplit("@", 1)[-1]
    if (not isinstance(auth, dict) or auth.get("dkim") != "pass" or auth.get("dmarc") != "pass"
            or auth.get("dmarc_domain") != domain or auth.get("arc_sealer") not in (None, "")
            or ("dkim_domain" in auth and auth["dkim_domain"] != domain)):
        _refuse("authentication_refused")
    timestamp, now = _parse_timestamp(message.get("timestamp")), datetime.now(UTC)
    if timestamp < now - timedelta(days=7) or timestamp > now + timedelta(minutes=5):
        _refuse("timestamp_refused")
    if not isinstance(message.get("html"), str):
        _refuse("template_refused")
    return _extract_password(message["html"], policy.origin, policy.recipient)


class _InvitationHTML(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.paragraphs: list[str] = []
        self.links: list[tuple[str, str]] = []
        self._tag = ""
        self._parts: list[str] = []
        self._href = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("p", "a") and not self._tag:
            self._tag, self._parts = tag, []
            self._href = dict(attrs).get("href", "") if tag == "a" else ""

    def handle_data(self, data: str) -> None:
        if self._tag:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == self._tag:
            value = "".join(self._parts).strip()
            (self.paragraphs if tag == "p" else self.links).append(value if tag == "p" else (value, self._href))
            self._tag = ""


def _cta_target(href: str, origin: str) -> bool:
    try:
        parsed = urlsplit(href)
        target = href
        if _TRACKING_HOST.fullmatch((parsed.hostname or "").lower()):
            if parsed.scheme != "https" or parsed.port is not None or parsed.username or parsed.password or parsed.query or parsed.fragment:
                return False
            match = re.fullmatch(r"/L0/(.+)/1/[^/]+/[^/]+", parsed.path)
            if not match:
                return False
            target = unquote(match.group(1))
        value = urlsplit(target)
        return target == f"{origin}/userlogin" and not value.query and not value.fragment and value.username is None and value.password is None
    except ValueError:
        return False


def _extract_password(html: str, origin: str, recipient: str) -> str:
    parser = _InvitationHTML()
    try:
        parser.feed(html)
        parser.close()
    except (TypeError, ValueError):
        _refuse("template_refused")
    if parser.paragraphs.count("Email") != 1 or parser.paragraphs.count("Temporary Password") != 1:
        _refuse("template_refused")
    email_at, password_at = parser.paragraphs.index("Email"), parser.paragraphs.index("Temporary Password")
    if email_at + 1 >= len(parser.paragraphs) or parser.paragraphs[email_at + 1] != recipient or password_at + 1 >= len(parser.paragraphs):
        _refuse("template_refused")
    password = parser.paragraphs[password_at + 1]
    # A malformed CTA must not create a window where the extracted value can reach a later error.
    from agent.redact import register_vault_redaction_value
    register_vault_redaction_value(password)
    ctas = [href for label, href in parser.links if label == "Sign In"]
    if (parser.paragraphs.count(password) != 1 or len(ctas) != 1 or not _cta_target(ctas[0], origin)
            or not (8 <= len(password) <= 256) or _CONTROL.search(password)):
        _refuse("template_refused")
    return password


def fetch_verified_invite(origin: str, message_id: str) -> VerifiedInvite:
    """Fetch and verify a configured invitation; returns its password only to vault internals."""
    canonical_origin = _strict_origin(origin)
    if not isinstance(message_id, str) or not message_id or len(message_id) > 512 or _CONTROL.search(message_id):
        _refuse("invalid_message_id")
    policy = _configured_policy(canonical_origin)
    try:
        api_key = get_secret("AGENTMAIL_API_KEY")
    except Exception:  # health: allow BLE001 -- provider exceptions may contain secrets; return fixed text only
        _refuse("secret_unavailable")
    if not isinstance(api_key, str) or not api_key:
        _refuse("secret_unavailable")
    from urllib.parse import quote
    message = _request_json(f"{_API_ROOT}/{quote(policy.inbox_id, safe='')}/messages/{quote(message_id, safe='')}", api_key)
    return VerifiedInvite(policy, _verify_message(message, policy, message_id))

"""Fail-closed browser primitives for the private CareLaunch enrollment flow."""
from __future__ import annotations

import json
import secrets
import time
from typing import Any

from agent.carelaunch_invite import EnrollmentPolicy, EnrollmentRefused
from agent.redact import register_vault_redaction_value
from agent.vault_login_classifier import build_inspection_js
from tools import browser_vault_tool as v


def _refuse(reason: str) -> None:
    raise EnrollmentRefused(reason) from None


_SELECTORS = {"login": "form[data-amplify-authenticator-signin]", "change": "form[data-amplify-authenticator-forcenewpassword]"}
_NAMES = {"login": (("username", "email"), ("password", "password")), "change": (("password", "password"), ("confirm_password", "password"))}


def _page_js(origin: str, kind: str, submit: bool = False) -> str:
    selector, wanted = _SELECTORS.get(kind), _NAMES.get(kind)
    if selector is None or wanted is None:
        _refuse("form_refused")
    ignored = "kind==='login'&&e.tagName==='INPUT'&&e.type==='checkbox'&&!e.required&&!e.name"
    action = "" if not submit else "const event=new Event('submit',{bubbles:true,cancelable:true});if(form.dispatchEvent(event)!==false||!event.defaultPrevented)return false;"
    return """(() => { 'use strict';
 if(location.origin!==%s||document.querySelectorAll('iframe,frame,object,embed').length)return false;
 const forms=document.querySelectorAll(%s);if(forms.length!==1)return false;const form=forms[0];
 const kind=%s,controls=Array.from(form.querySelectorAll('input,select,textarea')).filter(e=>!(%s)),wanted=%s;
 if(controls.length!==wanted.length||controls.some(e=>e.tagName!=='INPUT'))return false;
 if(wanted.some(([name,type])=>controls.filter(e=>e.name===name&&e.type===type).length!==1))return false;
 if(controls.some(e=>!wanted.some(([name,type])=>e.name===name&&e.type===type)))return false;
 const method=form.getAttribute('method'),target=new URL(form.getAttribute('action')||location.href,location.href);
 if((kind==='login'&&method?.toLowerCase()!=='post')||(kind==='change'&&method!==null&&method.toLowerCase()!=='post')||target.origin!==location.origin||target.username||target.password)return false;
 %s return true;
})()""" % (json.dumps(origin), json.dumps(selector), json.dumps(kind), ignored, json.dumps(wanted), action)  # noqa: UP031 -- JS percent syntax


def _result(task_id: str, expression: str) -> Any:
    try:
        raw = v._eval_js(task_id, expression)
        if not raw.get("success"):
            return None
        value = v._parse_json_result(raw.get("result"))
        return v._parse_json_result(value) if isinstance(value, str) else value
    except Exception:  # health: allow BLE001 -- page/transport exceptions may contain secret content so fixed result only
        return None


def _form_ok(task_id: str, origin: str, kind: str) -> bool:
    return _result(task_id, _page_js(origin, kind)) is True


def _require_pinned() -> None:
    if v._fill_pin.get() is None:
        _refuse("page_unpinned")


def check_page(task_id: str, origin: str, form_kind: str) -> Any:
    """Focus once, then pin the exact-origin channel which held the recognized form."""
    if form_kind not in _SELECTORS:
        _refuse("form_refused")
    checked = v._focus_bound_origin(task_id, origin, "login") or v._current_page_check(task_id)
    if checked is None or checked.origin != origin:
        _refuse("origin_refused")
    with v._pinned_page_session(task_id, checked) as moved:
        if moved is not None or not _form_ok(task_id, origin, form_kind):
            _refuse("form_refused")
    return checked


def _targets_js(origin: str, kind: str, nonce: str) -> str:
    selector, wanted = _SELECTORS[kind], _NAMES[kind]
    return """(() => { 'use strict';if(location.origin!==%s)return false;
 const forms=document.querySelectorAll(%s);if(forms.length!==1)return false;const form=forms[0],slot=%s,wanted=%s,inputs=Array.from(form.querySelectorAll('input'));
 const out=wanted.map(([name,type])=>{const e=inputs.filter(x=>x.name===name&&x.type===type)[0],index=e&&e.getAttribute(slot);return index===null||index===undefined?null:{__proto__:null,index:Number(index),name,type};});
 return out.some(x=>!x||!Number.isInteger(x.index))?false:out;
})()""" % (json.dumps(origin), json.dumps(selector), json.dumps("data-hermes-vault-slot-" + nonce), json.dumps(wanted))  # noqa: UP031 -- JS percent syntax


def _fills(targets: Any, kind: str, password: str, recipient: str) -> list[dict[str, Any]] | None:
    expected = _NAMES[kind]
    if not isinstance(targets, list) or len(targets) != len(expected) or any(not isinstance(item, dict) for item in targets):
        return None
    if any((item.get("name"), item.get("type")) != spec for item, spec in zip(targets, expected)):
        return None
    if len({item.get("index") for item in targets}) != len(targets) or not all(isinstance(item.get("index"), int) for item in targets):
        return None
    if kind == "login":
        if not recipient:
            return None
        return [{"index": targets[0]["index"], "token": "username", "value": recipient}, {"index": targets[1]["index"], "token": "current-password", "value": password}]
    return [{"index": item["index"], "token": "current-password", "value": password} for item in targets]


def fill_form(task_id: str, origin: str, kind: str, password: str, recipient: str = "") -> None:
    _require_pinned()
    nonce = secrets.token_urlsafe(18)
    with v._stamps_removed(task_id, nonce):
        if not _form_ok(task_id, origin, kind):
            _refuse("form_refused")
        _result(task_id, build_inspection_js(nonce))
        if not _form_ok(task_id, origin, kind):
            _refuse("form_refused")
        fills = _fills(_result(task_id, _targets_js(origin, kind, nonce)), kind, password, recipient)
        if fills is None:
            _refuse("form_refused")
        register_vault_redaction_value(password)
        if not v._js_write(task_id, fills, origin, nonce, {"password": password}).get("success"):
            _refuse("fill_refused")
        if not v._read_back(task_id, fills, nonce, origin).get("success"):
            _refuse("fill_refused")


def submit_form(task_id: str, origin: str, kind: str) -> None:
    _require_pinned()
    if _result(task_id, _page_js(origin, kind, submit=True)) is not True:
        _refuse("submit_refused")


def wait_for_change(task_id: str, origin: str) -> None:
    _require_pinned()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if _form_ok(task_id, origin, "change"):
            return
        time.sleep(0.1)
    _refuse("change_timeout")


def _identity_js(origin: str, recipient: str, organization_id: str, nonce: str, start: bool) -> str:
    key = "__carelaunch_verify_" + nonce
    if not start:
        return """(() => { 'use strict';if(location.origin!==%s)return false;let user;try{user=JSON.parse(localStorage.getItem('user')||'null')}catch(_){return null}if(!user)return null;if(user.userID!==%s||user.organizationID!==%s)return false;const r=window[%s];return r?{__proto__:null,done:r.done===true,ok:r.ok===true}:null;})()""" % tuple(map(json.dumps, (origin, recipient, organization_id, key)))  # noqa: UP031 -- JS percent syntax
    return """(() => { 'use strict';if(location.origin!==%s)return false;
 if(/\\/setup-totp(?:\\/|$)/.test(location.pathname))return false;if(/\\/userlogin(?:\\/|$)/.test(location.pathname)||document.querySelector(%s)||document.querySelector(%s))return null;
 let user;try{user=JSON.parse(localStorage.getItem('user')||'null')}catch(_){return null}if(!user)return null;if(user.userID!==%s||user.organizationID!==%s)return false;const prefix='CognitoIdentityServiceProvider.',suffix='.LastAuthUser',hits=[];
 for(const key of Object.keys(localStorage)){if(!key.startsWith(prefix)||!key.endsWith(suffix))continue;const last=localStorage.getItem(key),token=last&&localStorage.getItem(key.slice(0,-suffix.length)+'.'+last+'.idToken');try{const body=token&&token.split('.')[1],padded=body+'='.repeat((4-body.length%%4)%%4),claims=JSON.parse(atob(padded.replace(/-/g,'+').replace(/_/g,'/')));if(claims.email===%s&&claims['custom:organizationID']===%s&&claims.exp>Date.now()/1000)hits.push(token);}catch(_){}}
 if(hits.length===0)return null;if(hits.length>1)return false;if(window[%s])return true;window[%s]={__proto__:null,done:false,ok:false};const headers={Authorization:'Bearer '+hits[0],'X-Organization-ID':%s},request={headers,redirect:'error',credentials:'same-origin',cache:'no-store'};fetch('/api/User/'+encodeURIComponent(%s),request).then(r=>r.status===200?r.json():null).then(x=>{if(!x||x.userID!==%s)return false;if(Object.prototype.hasOwnProperty.call(x,'organizationID'))return x.organizationID===%s;return fetch('/api/admin/organization/'+encodeURIComponent(%s),request).then(r=>r.status===200?r.json():null).then(org=>!!org&&org.id===%s)}).then(ok=>window[%s]={__proto__:null,done:true,ok:ok===true}).catch(()=>window[%s]={__proto__:null,done:true,ok:false});return true;
})()""" % tuple(map(json.dumps, (origin, _SELECTORS["login"], _SELECTORS["change"], recipient, organization_id, recipient, organization_id, key, key, organization_id, recipient, recipient, organization_id, organization_id, organization_id, key, key)))  # noqa: UP031 -- JS percent syntax


def _clear_identity_js(origin: str, nonce: str) -> str:
    return "(() => { 'use strict';if(location.origin!==%s)return false;delete window[%s];return true;})()" % (json.dumps(origin), json.dumps("__carelaunch_verify_" + nonce))  # noqa: UP031 -- JS percent syntax


def verify_identity(task_id: str, policy: EnrollmentPolicy) -> bool:
    _require_pinned()
    nonce, deadline, started = secrets.token_urlsafe(18), time.monotonic() + 30, False
    try:
        while time.monotonic() < deadline:
            if not started:
                result = _result(task_id, _identity_js(policy.origin, policy.recipient, policy.organization_id, nonce, True))
                if result is False:
                    return False
                started = result is True
            else:
                state = _result(task_id, _identity_js(policy.origin, policy.recipient, policy.organization_id, nonce, False))
                if isinstance(state, dict) and state.get("done") is True:
                    return state.get("ok") is True
            time.sleep(0.1)
    finally:
        _result(task_id, _clear_identity_js(policy.origin, nonce))
    return False

"""Node-executed contracts for the CareLaunch enrollment page expressions."""
from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from agent.carelaunch_invite import EnrollmentPolicy, EnrollmentRefused
from tools import browser_vault_tool as v
from tools import carelaunch_enrollment_page as page

NODE = shutil.which("node")
ORIGIN = "https://care.example.test"
EMAIL = "agent@example.test"
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")


@pytest.fixture(autouse=True)
def _outer_page_pin():
    token = v._fill_pin.set(v._Pin(None, "fixture"))
    try:
        yield
    finally:
        v._fill_pin.reset(token)

_DOM = r"""
const location={origin:%(origin)s,href:%(origin)s+'/',pathname:%(path)s}; globalThis.location=location;
class E { constructor(tag,p={}) { Object.assign(this,{tagName:tag.toUpperCase(),attrs:{},children:[]},p); }
 getAttribute(k){return Object.hasOwn(this.attrs,k)?this.attrs[k]:null} setAttribute(k,v){this.attrs[k]=String(v)}
 requestSubmit(){globalThis.nativeSubmitted=true} dispatchEvent(e){globalThis.dispatched=true;if(this.cancelSubmit){e.preventDefault();return false}return true} }
const forms=[]; function form(kind, inputs, p={}) { const f=new E('form',p); f.attrs['data-amplify-authenticator-'+kind]=''; f.children=inputs; forms.push(f); return f; }
function input(name,type,p={}) { return new E('input',Object.assign({name,type},p)); }
function controls(f){return f.children}
const document={querySelectorAll(s){if(s==='iframe,frame,object,embed')return [];if(s.startsWith('form[')){const a=s.match(/data-amplify-authenticator-([^\]]+)/)[1];return forms.filter(f=>Object.hasOwn(f.attrs,'data-amplify-authenticator-'+a));}return [];},querySelector(s){return this.querySelectorAll(s)[0]||null}};globalThis.document=document;
E.prototype.querySelectorAll=function(s){return s==='input,select,textarea'?controls(this):s==='input'?controls(this).filter(x=>x.tagName==='INPUT'):[]};
"""


def _node(expression: str, setup: str = "", *, path: str = "/"):
    code = _DOM % {"origin": json.dumps(ORIGIN), "path": json.dumps(path)} + setup
    code += "\nPromise.resolve(" + expression + ").then(x=>process.stdout.write(JSON.stringify(x)));"
    return json.loads(subprocess.run([NODE, "-e", code], check=True, text=True, capture_output=True, timeout=30).stdout)


def _form(kind: str, extra: str = "", *, action: str = "/post", method: str | None = "post") -> str:
    fields = "input('username','email'),input('password','password')" if kind == "signin" else "input('password','password'),input('confirm_password','password')"
    attrs = {"action": action}
    if method is not None:
        attrs["method"] = method
    return "form(%r,[%s%s],{attrs:%s});" % (kind, fields, extra, json.dumps(attrs))  # noqa: UP031 -- JS template


@pytest.mark.parametrize(("kind", "selector_kind"), [("signin", "login"), ("forcenewpassword", "change")])
def test_real_forms_execute_and_accept_exact_controls(kind, selector_kind):
    assert _node(page._page_js(ORIGIN, selector_kind), _form(kind)) is True


def test_login_accepts_only_the_optional_unnamed_remember_device_checkbox():
    assert _node(page._page_js(ORIGIN, "login"), _form("signin", ",input('','checkbox',{required:false})")) is True
    assert _node(page._page_js(ORIGIN, "login"), _form("signin", ",input('remember','checkbox',{required:false})")) is False


def test_change_allows_no_method_but_submit_requires_amplify_handler_cancellation():
    setup = _form("forcenewpassword", method=None) + "forms[0].cancelSubmit=true;"
    assert _node(page._page_js(ORIGIN, "change"), setup) is True
    assert _node(page._page_js(ORIGIN, "change", submit=True), setup) is True
    assert _node(page._page_js(ORIGIN, "change", submit=True), _form("forcenewpassword", method=None)) is False
    assert _node(page._page_js(ORIGIN, "login"), _form("signin", method=None)) is False


@pytest.mark.parametrize("setup", [
    _form("signin", ",input('other','password')"),
    _form("forcenewpassword", ",input('password','password')"),
    _form("signin", ",new E('select',{name:'x'})"),
    _form("signin", action="https://else.example.test/post"),
])
def test_form_script_refuses_extra_duplicate_or_off_origin_controls(setup):
    assert _node(page._page_js(ORIGIN, "login"), setup) is False


def test_targets_use_exact_name_and_stamp_not_joined_inspection_name():
    setup = _form("signin") + "forms[0].children[0].id='login-username';forms[0].children[1].id='login-password';forms[0].children.forEach((e,i)=>e.setAttribute('data-hermes-vault-slot-n1',i));"
    assert _node(page._targets_js(ORIGIN, "login", "n1"), setup) == [
        {"index": 0, "name": "username", "type": "email"}, {"index": 1, "name": "password", "type": "password"}]


def _token(claims: dict) -> str:
    import base64
    return "x." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".x"


def _identity(setup: str, *, path: str = "/home"):
    return _node(page._identity_js(ORIGIN, EMAIL, "org-1", "n1", True), setup, path=path)


def _identity_verdict(setup: str):
    expression = page._identity_js(ORIGIN, EMAIL, "org-1", "n1", True)
    return _node("(async()=>{const started=" + expression + ";await new Promise(resolve=>setTimeout(resolve,0));return {started,state:window.__carelaunch_verify_n1,calls};})()", setup)


def test_identity_waits_for_storage_then_uses_exact_token_and_header():
    token = _token({"email": EMAIL, "custom:organizationID": "org-1", "exp": 4102444800})
    setup = """const store={user:JSON.stringify({userID:%s,organizationID:'org-1'})};globalThis.localStorage=Object.assign({getItem:k=>store[k]||null,setItem:(k,v)=>store[k]=v},store);globalThis.window=globalThis;
 const key='CognitoIdentityServiceProvider.pool.LastAuthUser';store[key]='opaque-uuid';store['CognitoIdentityServiceProvider.pool.opaque-uuid.idToken']=%s;Object.assign(localStorage,store);
 globalThis.atob=x=>Buffer.from(x,'base64').toString();let headers;globalThis.fetch=(u,o)=>{headers=o.headers;return Promise.resolve({status:200,json:()=>Promise.resolve({userID:%s,organizationID:'org-1'})})};""" % (json.dumps(EMAIL), json.dumps(token), json.dumps(EMAIL))  # noqa: UP031 -- JS template
    assert _identity(setup) is True
    poll = _node(page._identity_js(ORIGIN, EMAIL, "org-1", "n1", False), setup)
    assert poll is None  # a new page has no prior fetch verdict


def test_identity_treats_pending_auth_form_as_not_ready():
    assert _identity(_form("signin")) is None


def test_identity_rejects_ui_user_that_differs_from_expected_recipient():
    setup = """const store={user:JSON.stringify({userID:'other@example.test',organizationID:'org-1'})};globalThis.localStorage={getItem:k=>store[k]||null};globalThis.window=globalThis;"""
    assert _identity(setup) is False


@pytest.mark.parametrize(("user", "organization", "expected_ok", "expected_calls"), [
    ({"userID": EMAIL}, {"id": "org-1"}, True, ["/api/User/agent%40example.test", "/api/admin/organization/org-1"]),
    ({"userID": EMAIL}, {"id": "wrong"}, False, ["/api/User/agent%40example.test", "/api/admin/organization/org-1"]),
    ({"userID": EMAIL, "organizationID": "org-1"}, {"id": "wrong"}, True, ["/api/User/agent%40example.test"]),
    ({"userID": "wrong@example.test"}, {"id": "org-1"}, False, ["/api/User/agent%40example.test"]),
])
def test_identity_uses_admin_organization_only_after_exact_user(user, organization, expected_ok, expected_calls):
    token = _token({"email": EMAIL, "custom:organizationID": "org-1", "exp": 4102444800})
    setup = """const store={user:JSON.stringify({userID:%s,organizationID:'org-1'}),'CognitoIdentityServiceProvider.pool.LastAuthUser':'opaque','CognitoIdentityServiceProvider.pool.opaque.idToken':%s};globalThis.localStorage=Object.assign({getItem:k=>store[k]||null},store);globalThis.window=globalThis;globalThis.atob=x=>Buffer.from(x,'base64').toString();const replies=[%s,%s],calls=[];globalThis.fetch=(url,options)=>{calls.push(url);if(options.redirect!=='error'||options.cache!=='no-store'||options.credentials!=='same-origin'||options.headers['X-Organization-ID']!=='org-1')throw new Error('bad request');return Promise.resolve({status:200,json:()=>Promise.resolve(replies[calls.length-1])})};""" % (json.dumps(EMAIL), json.dumps(token), json.dumps(user), json.dumps(organization))  # noqa: UP031 -- JS template
    verdict = _identity_verdict(setup)
    assert verdict["started"] is True
    assert verdict["state"] == {"done": True, "ok": expected_ok}
    assert verdict["calls"] == expected_calls


@pytest.mark.parametrize("claims", [
    {"email": "wrong@example.test", "custom:organizationID": "org-1", "exp": 4102444800},
    {"email": EMAIL, "custom:organizationID": "wrong", "exp": 4102444800},
    {"email": EMAIL, "custom:organizationID": "org-1", "exp": 1},
])
def test_identity_rejects_wrong_claims(claims):
    token = _token(claims)
    setup = """const store={user:JSON.stringify({userID:%s,organizationID:'org-1'}),'CognitoIdentityServiceProvider.pool.LastAuthUser':'opaque','CognitoIdentityServiceProvider.pool.opaque.idToken':%s};globalThis.localStorage=Object.assign({getItem:k=>store[k]||null},store);globalThis.window=globalThis;globalThis.atob=x=>Buffer.from(x,'base64').toString();globalThis.fetch=()=>{throw new Error(\"unexpected fetch\")};""" % (json.dumps(EMAIL), json.dumps(token))  # noqa: UP031 -- JS template
    assert _identity(setup) is None


def test_direct_enrollment_helpers_refuse_an_unpinned_page():
    policy = EnrollmentPolicy(ORIGIN, EMAIL, EMAIL, "sender@example.test", "org-1")
    calls = (
        lambda: page.fill_form("task", ORIGIN, "login", "password", EMAIL),
        lambda: page.submit_form("task", ORIGIN, "login"),
        lambda: page.wait_for_change("task", ORIGIN),
        lambda: page.verify_identity("task", policy),
    )
    token = v._fill_pin.set(None)
    try:
        for call in calls:
            with pytest.raises(EnrollmentRefused, match="^page_unpinned$"):
                call()
    finally:
        v._fill_pin.reset(token)


def test_identity_rejects_ambiguous_tokens_and_wrong_origin_poll_and_cleans_only_origin():
    token = _token({"email": EMAIL, "custom:organizationID": "org-1", "exp": 4102444800})
    setup = """const store={user:JSON.stringify({userID:%s,organizationID:'org-1'}),'CognitoIdentityServiceProvider.a.LastAuthUser':'a','CognitoIdentityServiceProvider.a.a.idToken':%s,'CognitoIdentityServiceProvider.b.LastAuthUser':'b','CognitoIdentityServiceProvider.b.b.idToken':%s};globalThis.localStorage=Object.assign({getItem:k=>store[k]||null},store);globalThis.window=globalThis;globalThis.atob=x=>Buffer.from(x,'base64').toString();""" % (json.dumps(EMAIL), json.dumps(token), json.dumps(token))  # noqa: UP031 -- JS template
    assert _identity(setup) is False
    assert _node(page._identity_js(ORIGIN, EMAIL, "org-1", "n1", False), "location.origin='https://else.test';") is False
    assert _node(page._clear_identity_js(ORIGIN, "n1"), "location.origin='https://else.test';") is False

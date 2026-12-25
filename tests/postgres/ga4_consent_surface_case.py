"""Focused WSGI surface exercise with existing genuine PG16 + local TLS fixture.

The synthetic IdP fixture signs a test assertion, not native interactive
consent. It must never be mistaken for actual customer approval.
"""
from io import BytesIO
from urllib.parse import urlencode,parse_qs,urlsplit
import re
import secrets
from internal.runtime.ga4_core_consent import ISSUER,CLIENT,REDIRECT,PURPOSE
from internal.runtime.ga4_consent_surface_review import GA4ConsentSurfaceReview,ORIGIN,HOST,COOKIE

def run_surface(op,fixture,expect):
    app=GA4ConsentSurfaceReview(op)
    def request(path,method="GET",query="",form=None,cookie=None,origin=None,site="same-origin",host=HOST,scheme="https"):
        raw=urlencode(form or {}).encode() if form is not None else b""
        env={"PATH_INFO":path,"REQUEST_METHOD":method,"QUERY_STRING":query,
             "HTTP_HOST":host,"wsgi.url_scheme":scheme,"HTTP_SEC_FETCH_SITE":site,
             "CONTENT_LENGTH":str(len(raw)),"wsgi.input":BytesIO(raw)}
        if form is not None:env["CONTENT_TYPE"]="application/x-www-form-urlencoded"
        if origin is not None:env["HTTP_ORIGIN"]=origin
        if cookie is not None:env["HTTP_COOKIE"]=cookie
        outcome=[]
        body=b"".join(app(env,lambda s,h:outcome.append((s,dict(h)))))
        return int(outcome[0][0].split()[0]),outcome[0][1],body
    expect("consent_surface_wrong_host",request("/ga4",host="other.example.invalid")[0],403)
    expect("consent_surface_non_https",request("/ga4",scheme="http")[0],403)
    expect("consent_surface_cross_site_page",request("/ga4",site="cross-site")[0],403)
    status,headers,html=request("/ga4",site="none")
    expect("consent_surface_exact_page",(status,op.action.hex().encode() in html,b"name='decision'" in html,b"read-only aggregate" in html),(200,True,True,True))
    expect("consent_surface_no_issue_before_post",fixture.count,0)
    cookie=headers["Set-Cookie"].split(";",1)[0]
    expect("consent_surface_cookie_attributes",all(x in headers["Set-Cookie"] for x in ("Secure","HttpOnly","SameSite=Lax","Path=/")),True)
    csrf=re.search(rb"name='csrf' value='([A-Za-z0-9_-]+)'",html).group(1).decode()
    form={"action":op.action.hex(),"csrf":csrf,"decision":"approve"}
    expect("consent_surface_approve_missing_cookie",request("/ga4/approve","POST",form=form,origin=ORIGIN)[0],403)
    expect("consent_surface_approve_foreign_origin",request("/ga4/approve","POST",form=form,cookie=cookie,origin="https://other.example.invalid")[0],403)
    expect("consent_surface_approve_wrong_action",request("/ga4/approve","POST",form={**form,"action":"0"*64},cookie=cookie,origin=ORIGIN)[0],403)
    expect("consent_surface_approve_wrong_csrf",request("/ga4/approve","POST",form={**form,"csrf":"wrong"},cookie=cookie,origin=ORIGIN)[0],403)
    status,headers,body=request("/ga4/approve","POST",form=form,cookie=cookie,origin=ORIGIN)
    expect("consent_surface_approve_exact_redirect",(status,body),(303,b""))
    q=parse_qs(urlsplit(headers["Location"]).query)
    pending=app._browser.pending # isolated fixture only, never browser output.
    expect("consent_surface_dedicated_client_scope_pkce",(q["client_id"],q["redirect_uri"],q["code_challenge"],q["prompt"],q["scope"],q["smarton_action_sha256"]),
        ([CLIENT],[REDIRECT],[pending.challenge],["consent"],["openid smarton_ga4_consent"],[op.action.hex()]))
    expect("consent_surface_no_verifier_in_http",pending.verifier not in headers["Location"],True)
    expect("consent_surface_second_issue_denied",request("/ga4/approve","POST",form=form,cookie=cookie,origin=ORIGIN)[0],403)
    code=fixture.prepare(pending)
    args={"state":pending.state,"code":code,"iss":ISSUER,"session_state":"00000000-0000-0000-0000-000000000001"}
    def callback(a,ck=cookie):return request("/ga4/callback",query=urlencode(a),cookie=ck,site="cross-site")
    expect("consent_surface_wrong_issuer",callback({**args,"iss":"https://other.example.invalid"})[0],403)
    expect("consent_surface_wrong_state",callback({**args,"state":secrets.token_urlsafe(32)})[0],403)
    expect("consent_surface_no_browser_binding",callback(args,None)[0],403)
    expect("consent_surface_bad_native_hint",callback({**args,"session_state":"not-uuid"})[0],403)
    expect("consent_surface_no_exchange_on_invalid",fixture.count,0)
    status,headers,body=callback(args)
    proof=app.receipt
    expect("consent_surface_verified_hold",(status,proof is not None,proof.execution_authorized,b"Collection remains disabled" in body),(200,True,False,True))
    expect("consent_surface_no_token_or_session_output",proof.token_sha256.hex().encode() not in body and "__Host-smarton-ga4-consent-review=;" in headers["Set-Cookie"],True)
    expect("consent_surface_callback_replay_denied",callback(args)[0],403)
    expect("consent_surface_actual_one_exchange",fixture.count,1)
    return pending,code,proof

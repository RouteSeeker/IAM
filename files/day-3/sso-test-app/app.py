# =====================================================================
#  SSO TEST APP  -  logs you in through Keycloak, then says hello.
#  Two doors in, so we can compare them:
#     /login/oidc   -> OpenID Connect (OIDC)  = modern, JSON tokens
#     /login/saml   -> SAML 2.0               = older, XML "assertions"
#  After login it shows: your name, username, email and your AD groups.
#  Settings come from environment variables (set in docker-compose.yml).
#  Lab use only: plain HTTP, logins kept in memory (lost on restart).
# =====================================================================
import base64, datetime, hashlib, json, os, secrets, threading, time, zlib
from urllib.parse import urlencode

import jwt                      # PyJWT: checks the OIDC ID token
import requests                 # talks to Keycloak's back door
from flask import Flask, abort, redirect, render_template_string, request, session
from lxml import etree          # reads SAML XML
from signxml import XMLVerifier # checks the SAML signature

# ---------- settings (from docker-compose.yml) ----------
APP_NAME       = os.environ.get("APP_NAME", "SSO Test App")
PUBLIC_URL     = os.environ["PUBLIC_URL"].rstrip("/")     # how browsers reach this app
KEYCLOAK_URL   = os.environ["KEYCLOAK_URL"].rstrip("/")   # how browsers AND this app reach Keycloak
REALM          = os.environ["REALM"]
OIDC_CLIENT_ID = os.environ.get("OIDC_CLIENT_ID", "sso-test-oidc")
OIDC_SECRET    = os.environ.get("OIDC_CLIENT_SECRET", "")
SAML_ENTITY_ID = os.environ.get("SAML_ENTITY_ID", "sso-test-saml")
REQUIRED_GROUP = os.environ.get("REQUIRED_GROUP", "").strip()   # empty = everyone may enter
REQUIRED_GROUPS = [g.strip() for g in REQUIRED_GROUP.split(",") if g.strip()]   # "A,B" = member of A OR B

REALM_URL = f"{KEYCLOAK_URL}/realms/{REALM}"
OIDC_REDIRECT = f"{PUBLIC_URL}/callback/oidc"
SAML_ACS = f"{PUBLIC_URL}/saml/acs"
NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
      "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "md": "urn:oasis:names:tc:SAML:2.0:metadata",
      "ds": "http://www.w3.org/2000/09/xmldsig#"}

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True)

# Logged-in people live here (in memory). The browser cookie only holds a random key.
LOGINS, PENDING_SAML, LOCK = {}, {}, threading.Lock()


# ---------- small helpers ----------
def oidc_config():
    """Keycloak's 'menu' of OIDC addresses (the .well-known document)."""
    return requests.get(f"{REALM_URL}/.well-known/openid-configuration", timeout=10).json()

def saml_idp_cert():
    """Keycloak's public SAML certificate, read from its SAML metadata."""
    xml = requests.get(f"{REALM_URL}/protocol/saml/descriptor", timeout=10).content
    tree = etree.fromstring(xml)
    for kd in tree.iterfind(".//md:IDPSSODescriptor/md:KeyDescriptor", NS):
        if kd.get("use") in (None, "signing"):
            cert = kd.find(".//ds:X509Certificate", NS).text.strip()
            return "-----BEGIN CERTIFICATE-----\n" + cert + "\n-----END CERTIFICATE-----\n"
    raise RuntimeError("No signing certificate in Keycloak SAML metadata")

def start_login(protocol, user):
    """Remember who logged in, and put only a random key in the cookie."""
    groups = sorted({g.lstrip("/") for g in user.get("groups", [])})
    user["groups"] = groups
    user["protocol"] = protocol
    user["allowed"] = (not REQUIRED_GROUPS) or any(g in groups for g in REQUIRED_GROUPS)
    key = secrets.token_urlsafe(24)
    with LOCK:
        LOGINS[key] = user
    session.clear()
    session["login"] = key

def current_user():
    with LOCK:
        return LOGINS.get(session.get("login", ""))

def parse_time(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()


# ---------- pages ----------
PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>{{ app_name }}</title>
<style>
 body{font-family:Segoe UI,Arial,sans-serif;max-width:860px;margin:40px auto;padding:0 16px;color:#222}
 .card{border:1px solid #ddd;border-radius:10px;padding:18px 22px;margin:16px 0}
 .btn{display:inline-block;padding:10px 18px;margin:6px 8px 6px 0;border-radius:6px;color:#fff;text-decoration:none}
 .oidc{background:#1a73e8}.saml{background:#7b1fa2}.out{background:#555}
 .ok{background:#e6f4ea;border-color:#34a853}.no{background:#fce8e6;border-color:#ea4335}
 table{border-collapse:collapse}td{padding:4px 14px 4px 0;vertical-align:top}
 pre{background:#f6f8fa;padding:12px;overflow:auto;font-size:12px;border-radius:6px}
 .tag{display:inline-block;background:#eef;border-radius:4px;padding:2px 8px;margin:2px}
</style></head><body>
<h1>{{ app_name }}</h1>
{% if error %}<div class="card no"><b>Login problem:</b> {{ error }}</div>{% endif %}
{% if not user %}
  <div class="card">
   <p>You are <b>not logged in</b>. Pick a way to log in through Keycloak (realm <code>{{ realm }}</code>):</p>
   <a class="btn oidc" href="/login/oidc">Log in with OIDC</a>
   <a class="btn saml" href="/login/saml">Log in with SAML</a>
   {% if required_group %}<p>Only members of the group <b>{{ required_group }}</b> may use this app.</p>{% endif %}
  </div>
{% else %}
  <div class="card {{ 'ok' if user.allowed else 'no' }}">
   <h2>Hello {{ user.name or user.username }}!</h2>
   {% if not user.allowed %}<p><b>ACCESS DENIED</b>: you are not in the group <b>{{ required_group }}</b>.</p>{% endif %}
   <table>
    <tr><td>Logged in with</td><td><b>{{ user.protocol }}</b></td></tr>
    <tr><td>Username</td><td>{{ user.username }}</td></tr>
    <tr><td>Email</td><td>{{ user.email or "(none sent)" }}</td></tr>
    <tr><td>Groups</td><td>{% for g in user.groups %}<span class="tag">{{ g }}</span>{% else %}(none sent){% endfor %}</td></tr>
    {% if required_group %}<tr><td>Needs group</td><td>{{ required_group }}</td></tr>{% endif %}
   </table>
   <p><a class="btn out" href="/logout">Log out of this app</a>
      <a class="btn out" href="/logout/keycloak">Log out of Keycloak too</a></p>
  </div>
  <div class="card"><h3>What Keycloak sent us ({{ user.protocol }})</h3>
   <pre>{{ user.raw }}</pre></div>
{% endif %}
</body></html>"""

def show(user=None, error=None, code=200):
    return render_template_string(PAGE, app_name=APP_NAME, realm=REALM, user=user,
                                  error=error, required_group=REQUIRED_GROUP), code

@app.get("/")
def home():
    return show(current_user())

@app.get("/health")
def health():
    return "ok"


# =====================================================================
#  DOOR 1: OIDC  (Authorization Code flow + PKCE)
#  1. We send the browser to Keycloak with a "state" and a "nonce".
#  2. Keycloak logs the user in and sends the browser back with a "code".
#  3. Our server swaps the code (+ client secret) for tokens, server-to-server.
#  4. We check the ID token's signature, issuer, audience, expiry and nonce.
# =====================================================================
@app.get("/login/oidc")
def login_oidc():
    cfg = oidc_config()
    state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    session["oidc"] = {"state": state, "nonce": nonce, "verifier": verifier}
    params = {"client_id": OIDC_CLIENT_ID, "response_type": "code", "scope": "openid profile email",
              "redirect_uri": OIDC_REDIRECT, "state": state, "nonce": nonce,
              "code_challenge": challenge, "code_challenge_method": "S256"}
    return redirect(cfg["authorization_endpoint"] + "?" + urlencode(params))

@app.get("/callback/oidc")
def callback_oidc():
    saved = session.pop("oidc", None)
    if request.args.get("error"):
        return show(error=f"Keycloak said: {request.args.get('error')} - {request.args.get('error_description', '')}", code=400)
    if not saved or request.args.get("state") != saved["state"]:
        return show(error="State did not match (old or forged login link). Try again.", code=400)
    cfg = oidc_config()
    resp = requests.post(cfg["token_endpoint"], timeout=10, data={
        "grant_type": "authorization_code", "code": request.args.get("code", ""),
        "redirect_uri": OIDC_REDIRECT, "client_id": OIDC_CLIENT_ID,
        "client_secret": OIDC_SECRET, "code_verifier": saved["verifier"]})
    if resp.status_code != 200:
        return show(error=f"Token swap failed ({resp.status_code}): {resp.text[:300]}", code=400)
    tokens = resp.json()
    signing_key = jwt.PyJWKClient(cfg["jwks_uri"]).get_signing_key_from_jwt(tokens["id_token"])
    try:
        claims = jwt.decode(tokens["id_token"], signing_key.key, algorithms=["RS256"],
                            audience=OIDC_CLIENT_ID, issuer=cfg["issuer"], leeway=60)
    except jwt.PyJWTError as e:
        return show(error=f"ID token check failed: {e}", code=400)
    if claims.get("nonce") != saved["nonce"]:
        return show(error="Nonce did not match.", code=400)
    start_login("OIDC", {
        "username": claims.get("preferred_username"), "email": claims.get("email"),
        "name": claims.get("name") or claims.get("given_name"),
        "groups": claims.get("groups", []), "id_token": tokens["id_token"],
        "raw": "ID token claims:\n" + json.dumps(claims, indent=2)})
    return redirect("/")


# =====================================================================
#  DOOR 2: SAML 2.0  (SP-initiated, HTTP-Redirect out, HTTP-POST back)
#  1. We send the browser to Keycloak with an XML "AuthnRequest" (zipped in the URL).
#  2. Keycloak logs the user in and makes the browser POST an XML "Response" to /saml/acs.
#  3. We check Keycloak's signature with its public certificate, then check
#     who it is for (Audience), where it is for (Destination), the time window
#     and that it answers a request WE sent (InResponseTo).
# =====================================================================
@app.get("/login/saml")
def login_saml():
    req_id = "_" + secrets.token_hex(16)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    authn = (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" '
             f'ID="{req_id}" Version="2.0" IssueInstant="{now}" '
             f'Destination="{REALM_URL}/protocol/saml" AssertionConsumerServiceURL="{SAML_ACS}" '
             f'ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">'
             f'<saml:Issuer>{SAML_ENTITY_ID}</saml:Issuer></samlp:AuthnRequest>')
    deflated = zlib.compress(authn.encode())[2:-4]          # raw DEFLATE, as the SAML spec wants
    with LOCK:
        PENDING_SAML[req_id] = time.time()
        for old in [k for k, t in PENDING_SAML.items() if time.time() - t > 600]:
            del PENDING_SAML[old]
    query = urlencode({"SAMLRequest": base64.b64encode(deflated).decode()})
    return redirect(f"{REALM_URL}/protocol/saml?{query}")

@app.post("/saml/acs")
def saml_acs():
    raw = base64.b64decode(request.form.get("SAMLResponse", ""))
    try:
        # verify() only returns the part that is really signed -> we use ONLY that part.
        signed = XMLVerifier().verify(raw, x509_cert=saml_idp_cert()).signed_xml
    except Exception as e:
        return show(error=f"SAML signature check failed: {e}", code=400)
    if etree.QName(signed).localname != "Response":
        return show(error="Keycloak must sign the whole Response ('Sign documents' ON).", code=400)
    status = signed.find("samlp:Status/samlp:StatusCode", NS).get("Value")
    if not status.endswith(":Success"):
        return show(error=f"Keycloak said: {status}", code=400)
    if signed.get("Destination") != SAML_ACS:
        return show(error=f"Destination is {signed.get('Destination')}, expected {SAML_ACS}", code=400)
    with LOCK:
        if PENDING_SAML.pop(signed.get("InResponseTo", ""), None) is None:
            return show(error="This SAML response does not answer a login we started (old or replayed).", code=400)
    a = signed.find("saml:Assertion", NS)
    if a is None:
        return show(error="No readable Assertion (is 'Encrypt assertions' ON? turn it OFF).", code=400)
    cond = a.find("saml:Conditions", NS)
    now = time.time()
    if now < parse_time(cond.get("NotBefore")) - 60 or now > parse_time(cond.get("NotOnOrAfter")) + 60:
        return show(error="SAML assertion is outside its time window (check clocks).", code=400)
    audiences = [x.text for x in cond.iterfind("saml:AudienceRestriction/saml:Audience", NS)]
    if SAML_ENTITY_ID not in audiences:
        return show(error=f"Assertion is for {audiences}, not for {SAML_ENTITY_ID}", code=400)
    attrs = {}
    for at in a.iterfind("saml:AttributeStatement/saml:Attribute", NS):
        attrs.setdefault(at.get("Name"), []).extend(v.text or "" for v in at.iterfind("saml:AttributeValue", NS))
    first = lambda n: (attrs.get(n) or [None])[0]
    name_id = a.findtext("saml:Subject/saml:NameID", namespaces=NS)
    full = " ".join(x for x in [first("firstName"), first("lastName")] if x)
    start_login("SAML", {
        "username": first("username") or name_id, "email": first("email"),
        "name": full or None, "groups": attrs.get("groups", []),
        "raw": "NameID: " + str(name_id) + "\nAttributes:\n" + json.dumps(attrs, indent=2)
               + "\n\nAssertion XML:\n" + etree.tostring(a, pretty_print=True).decode()})
    return redirect("/")


# ---------- logout ----------
@app.get("/logout")
def logout():
    with LOCK:
        LOGINS.pop(session.get("login", ""), None)
    session.clear()
    return redirect("/")

@app.get("/logout/keycloak")
def logout_keycloak():
    """Forget the user here AND end their Keycloak session (so SSO asks for a password again)."""
    user = current_user() or {}
    logout()
    params = {"client_id": OIDC_CLIENT_ID, "post_logout_redirect_uri": PUBLIC_URL + "/"}
    if user.get("id_token"):
        params["id_token_hint"] = user["id_token"]
    return redirect(f"{REALM_URL}/protocol/openid-connect/logout?" + urlencode(params))

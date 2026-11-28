"""Self-check for tokens, the /v1 API and the admin pages.

  1. Tokens: only the hash is stored, the plaintext is shown once; disabled and expired tokens are
     refused; last-used is stamped; names are validated; changes go to the log.
  2. /v1 is read-only JSON behind a bearer token and nothing else (a cookie login does not work
     there, a token does not open a page, no docs or schema are served).
  3. The pages: first-run setup, login with return-to that never leaves the site, password change,
     the Sources page flags unmapped and quiet sources, and the viewer shows the same data as the API,
     highlights matches, and escapes whatever the logs contain.

Run directly: python3 tests/test_api_and_ui.py
"""
import shutil
import sys
import time
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import _fixtures as fx  # noqa: E402

data, logs, cfg = fx.make_env()

from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session, select  # noqa: E402

from app.database import engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import ApiToken, User  # noqa: E402
from app.services import clock, tokens  # noqa: E402

clock.now = lambda: fx.NOW
cfg.write_text(fx.SOURCES_YML)
fx.build_logs(logs)
init_db()

client = TestClient(app)  # an API caller
admin = TestClient(app)  # a signed-in browser
anon = TestClient(app, follow_redirects=False)


def H(token):
    return {"Authorization": f"Bearer {token}"}


def test_tokens():
    row, plain = tokens.create("n8n", "the sweep", 30)
    assert plain.startswith("loglook_") and len(plain) > 40
    with Session(engine) as s:
        stored = s.exec(select(ApiToken)).all()
    assert len(stored) == 1 and plain not in (stored[0].token_hash + stored[0].name + stored[0].note) and stored[0].token_hash == tokens.hash_token(plain), "only the hash is kept"
    got, reason = tokens.authenticate(plain)
    assert got and got.name == "n8n" and reason == ""
    assert tokens.authenticate(plain + "x")[0] is None and tokens.authenticate("")[1] == "unknown token"
    with Session(engine) as s:
        assert s.get(ApiToken, row.id).last_used_at is not None, "last use is stamped"
    first = None
    with Session(engine) as s:
        first = s.get(ApiToken, row.id).last_used_at
    clock.now = lambda: fx.NOW + timedelta(seconds=30)
    tokens.authenticate(plain)
    with Session(engine) as s:
        assert s.get(ApiToken, row.id).last_used_at == first, "not rewritten on every call"
    clock.now = lambda: fx.NOW + timedelta(minutes=5)
    tokens.authenticate(plain)
    with Session(engine) as s:
        assert s.get(ApiToken, row.id).last_used_at > first, "refreshed once a minute has passed"
    clock.now = lambda: fx.NOW
    tokens.toggle(row.id)
    assert tokens.authenticate(plain)[1] == "token disabled"
    tokens.toggle(row.id)
    with Session(engine) as s:
        t = s.get(ApiToken, row.id)
        t.expires_at = fx.NOW - timedelta(days=1)  # relative to the test clock, not the wall clock
        s.add(t)
        s.commit()
    assert tokens.authenticate(plain)[1] == "token expired"
    for bad in ("", "a b", "x" * 41, "bad/name", "n8n"):
        try:
            tokens.create(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted name {bad!r}")
    for days in (0, -1, tokens.MAX_EXPIRY_DAYS + 1):
        try:
            tokens.create("short", "", days)
        except ValueError:
            continue
        raise AssertionError(f"accepted expiry {days}")
    tokens.delete_token(row.id)
    assert tokens.authenticate(plain)[0] is None


def test_api():
    _, plain = tokens.create("claude", "ad hoc questions")
    for path in ("/v1/health", "/v1/sources", "/v1/lines?source=switch", "/v1/top?source=switch", "/v1/count?source=switch&pattern=x"):
        r = client.get(path)
        assert r.status_code == 401 and "WWW-Authenticate" in r.headers, path
        assert client.get(path, headers=H("loglook_nope")).status_code == 401
        assert client.get(path, headers={"Authorization": "Basic abc"}).status_code == 401
    assert client.get("/healthz").json() == {"status": "ok"}, "the container check needs no token"
    for hidden in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(hidden).status_code == 404, f"{hidden} is not served"

    r = client.get("/v1/health", headers=H(plain)).json()
    assert r["status"] == "ok" and r["sources"] == 5 and r["config_error"] is None

    r = client.get("/v1/sources", headers=H(plain)).json()
    assert r["quiet"] == ["silent-box"] and r["unmapped"] == ["10.42.11.99"]
    names = {s["name"]: s for s in r["sources"]}
    assert names["ruckus-ap"]["quiet"] is False and names["switch"]["quiet"] is None

    r = client.get("/v1/lines?source=ruckus-ap&q=status=fail", headers=H(plain)).json()
    assert r["matched"] == 1 and r["lines"][0]["text"].startswith("mping")
    r = client.get("/v1/lines?source=ruckus-ap&q=disassociated&limit=3&exclude=" + fx.MAC_BUSY, headers=H(plain)).json()
    assert r["returned"] == 3 and r["matched"] == 5
    assert client.get("/v1/lines?source=nope", headers=H(plain)).status_code == 404
    assert client.get("/v1/lines?source=switch&include=(", headers=H(plain)).status_code == 400
    for bad in ("hours=0", "hours=5000", "ago=-1", "ago=99999", "limit=0", "limit=501"):
        assert client.get(f"/v1/lines?source=switch&{bad}", headers=H(plain)).status_code == 422, bad

    r = client.get("/v1/top?source=ruckus-ap&top=2", headers=H(plain)).json()
    assert len(r["top"]) == 2 and r["top"][0]["count"] >= r["top"][1]["count"] and r["window"]["hours"] == 24
    pat = "STA%20(%5B0-9a-f:%5D%7B17%7D)%20IEEE"
    r = client.get(f"/v1/count?source=ruckus-ap&pattern={pat}", headers=H(plain)).json()
    assert r["top"][0] == {"value": fx.MAC_BUSY, "count": 500}
    yesterday = client.get(f"/v1/count?source=ruckus-ap&pattern={pat}&ago=24", headers=H(plain)).json()
    assert yesterday["top"][0]["count"] < 200 and yesterday["window"]["ago"] == 24
    assert client.get("/v1/count?source=ruckus-ap&pattern=", headers=H(plain)).status_code == 400
    for method in ("post", "put", "delete", "patch"):
        assert getattr(client, method)("/v1/lines?source=switch", headers=H(plain)).status_code == 405, "nothing in /v1 changes anything"

    # a bad edit to sources.yml: the API keeps working from the last good one
    time.sleep(0.01)
    cfg.write_text("sources: [broken\n")
    h = client.get("/v1/health", headers=H(plain)).json()
    assert h["status"] == "degraded" and "not valid YAML" in h["config_error"]
    assert client.get("/v1/lines?source=switch", headers=H(plain)).status_code == 200
    time.sleep(0.01)
    cfg.write_text(fx.SOURCES_YML)


def test_the_two_planes_stay_apart():
    _, plain = tokens.create("probe")
    for method, path in (("get", "/tokens"), ("get", "/logs"), ("get", "/sources"), ("get", "/account"), ("post", "/tokens"), ("post", "/tokens/1/delete"), ("post", "/tokens/1/toggle"), ("post", "/account/password")):
        r = getattr(anon, method)(path, headers=H(plain))
        assert r.status_code == 303 and r.headers["location"].startswith("/login"), f"{path}: a token is not a login"
    assert admin.get("/v1/health").status_code == 401, "a signed-in browser is not accepted on /v1"


def test_setup_login_password():
    r = anon.get("/login")
    assert r.status_code == 303 and r.headers["location"] == "/setup", "no user yet: go to setup"
    assert anon.get("/tokens").headers["location"].startswith("/login")
    assert "Create account" in anon.get("/setup").text
    for form, msg in (({"username": " ", "password": "longenough", "password_confirm": "longenough"}, "Enter a username"), ({"username": "a", "password": "short", "password_confirm": "short"}, "at least 8"), ({"username": "a", "password": "longenough", "password_confirm": "different1"}, "do not match")):
        r = anon.post("/setup", data=form)
        assert r.status_code == 400 and msg in r.text, msg
    with Session(engine) as s:
        assert s.exec(select(User)).first() is None
    r = admin.post("/setup", data={"username": "chris", "password": "correct-horse", "password_confirm": "correct-horse"}, follow_redirects=False)
    assert r.status_code == 303 and admin.get("/account").status_code == 200, "setup signs you in"
    assert anon.get("/setup").headers["location"] == "/login", "setup is closed once there is a user"
    r = anon.post("/setup", data={"username": "evil", "password": "correct-horse", "password_confirm": "correct-horse"})
    assert r.status_code == 303 and r.headers["location"] == "/login"
    with Session(engine) as s:
        assert [u.username for u in s.exec(select(User)).all()] == ["chris"], "a second admin cannot be created through setup"
        assert "correct-horse" not in s.exec(select(User)).first().password_hash

    r = anon.get("/tokens/../tokens?x=1")
    r = anon.get("/logs?source=switch")
    assert r.headers["location"] == "/login?next=%2Flogs%3Fsource%3Dswitch", r.headers["location"]
    r = anon.post("/login", data={"username": "chris", "password": "wrong", "next": "/logs"})
    assert r.status_code == 400 and "Invalid" in r.text and 'name="next" value="/logs"' in r.text
    r = anon.post("/login", data={"username": "chris", "password": "correct-horse", "next": "/logs?source=switch"})
    assert r.status_code == 303 and r.headers["location"] == "/logs?source=switch"
    for evil in ("https://evil.example", "//evil.example", "/\\evil.example", "evil", "/ok\r\nX-Injected: 1"):
        r = TestClient(app, follow_redirects=False).post("/login", data={"username": "chris", "password": "correct-horse", "next": evil})
        assert r.status_code == 303 and r.headers["location"] == "/", f"{evil!r} -> {r.headers['location']}"

    r = admin.post("/account/password", data={"current_password": "nope", "new_password": "another-pass1", "new_password_confirm": "another-pass1"}, follow_redirects=True)
    assert "Current password is incorrect" in r.text
    r = admin.post("/account/password", data={"current_password": "correct-horse", "new_password": "short", "new_password_confirm": "short"}, follow_redirects=True)
    assert "at least 8" in r.text
    r = admin.post("/account/password", data={"current_password": "correct-horse", "new_password": "another-pass1", "new_password_confirm": "another-pass1"}, follow_redirects=True)
    assert "Password updated" in r.text
    assert anon.post("/login", data={"username": "chris", "password": "correct-horse"}).status_code == 400, "the old password no longer works"
    assert anon.post("/login", data={"username": "chris", "password": "another-pass1"}).status_code == 303
    r = admin.post("/logout", follow_redirects=False)
    assert r.status_code == 303 and admin.get("/account", follow_redirects=False).status_code == 303
    admin.post("/login", data={"username": "chris", "password": "another-pass1"})


def test_tokens_page():
    import logging

    logged = []
    handler = logging.Handler()
    handler.emit = lambda record: logged.append(record.getMessage())
    logging.getLogger("loglook").addHandler(handler)
    logging.getLogger("loglook").setLevel(logging.INFO)
    r = admin.post("/tokens", data={"name": "sweep", "note": "nightly", "expires_days": "30"})
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    plain = r.text.split('<pre id="new-token">')[1].split("</pre>")[0]
    assert plain.startswith("loglook_") and tokens.authenticate(plain)[0].name == "sweep"
    listing = admin.get("/tokens")
    assert "sweep" in listing.text and plain not in listing.text, "shown once, never again"
    assert admin.post("/tokens", data={"name": "sweep"}).status_code == 400
    assert "whole number" in admin.post("/tokens", data={"name": "x1", "expires_days": "soon"}).text
    assert "Name must be" in admin.post("/tokens", data={"name": "bad name"}).text
    with Session(engine) as s:
        tid = s.exec(select(ApiToken).where(ApiToken.name == "sweep")).first().id
    admin.post(f"/tokens/{tid}/toggle")
    assert tokens.authenticate(plain)[1] == "token disabled"
    admin.post(f"/tokens/{tid}/delete")
    assert tokens.authenticate(plain)[0] is None
    assert [m.split(" token")[0] for m in logged] == ["admin chris created", "admin chris toggled", "admin chris deleted"], logged
    assert "sweep" in logged[0] and "expires in 30 days" in logged[0]
    logging.getLogger("loglook").removeHandler(handler)


def test_sources_page():
    page = admin.get("/sources").text
    assert "10.42.11.99" in page and "no name" in page and "silent-box" in page and "Quiet for longer than expected" in page
    assert "1 device sending logs has no name yet" in page and 'value="10.42.11.99"' in page and "Name it" in page
    assert 'href="/logs?source=ruckus-ap"' in page
    assert "<details" not in page and ">Edit<" not in page, "rows are edited in place"
    assert 'name="name" form="src-' in page and 'name="quiet_after" form="src-' in page and "Name it" in page and ">Save<" in page


def test_the_nav_flags_sources_that_need_a_look():
    from app.services import sources
    from app.templating import templates

    assert sources.attention() == 2, "one device with no name (10.42.11.99) and one gone quiet (silent-box)"
    page = admin.get("/logs?source=ruckus-ap").text
    assert 'href="/sources" data-attn>Sources <span class="navcount">2</span>' in page, "boxed, with the count, on every page"
    assert 'Menu <span class="navcount">2</span>' in page, "and on the phone's Menu button"
    assert 'Tokens</a>' in page and 'href="/account"' in page and "Log out" in page, "Account and Log out live in the user menu"
    real = templates.env.globals["sources_attention"]
    templates.env.globals["sources_attention"] = lambda: 0
    try:
        page = admin.get("/logs?source=ruckus-ap").text
        assert "data-attn" not in page and "navcount" not in page, "nothing to flag: a plain link"
    finally:
        templates.env.globals["sources_attention"] = real


def test_naming_devices_in_the_ui_from_a_clean_start():
    from pathlib import Path

    from app.services import sources

    import logging
    import re

    logged = []
    handler = logging.Handler()
    handler.emit = lambda record: logged.append(record.getMessage())
    logging.getLogger("loglook").addHandler(handler)
    plain_token = tokens.create("uisources")[1]
    original = cfg.read_text()
    cfg.unlink()
    try:
        h = client.get("/v1/health", headers=H(plain_token)).json()
        assert h["status"] == "ok" and h["sources"] == 0, "nothing named yet is fine: everything is readable by IP without setup"
        page = admin.get("/sources").text
        assert "sources.yml has a problem" not in page and "no name yet" in page and "10.42.11.5" in page, "first run: no file, and no error"
        first_run = admin.get("/logs").text
        assert "lines read" in first_run and "No logs found yet" not in first_run, "first run: devices nobody has named yet are readable by IP, no setup needed"
        r = admin.post("/sources/add", data={"ip": "10.42.11.5", "name": "ap", "quiet_after": "15m"})
        assert r.status_code == 200 and "Added ap (10.42.11.5)" in r.text, "the file is created by the first save"
        assert cfg.exists() and "ap" in cfg.read_text()
        assert admin.get("/logs?source=ap").status_code == 200 and client.get("/v1/sources", headers=H(plain_token)).json()["sources"][0]["name"] == "ap"
        r = admin.post("/sources/10.42.11.5/update", data={"name": "wifi-ap", "quiet_after": ""})
        assert "Saved wifi-ap" in r.text and 'value="wifi-ap"' in r.text
        for form, url, words in (
            ({"ip": "10.42.11.9", "name": "wifi-ap"}, "/sources/add", "used twice"),
            ({"ip": "nope", "name": "x"}, "/sources/add", "not an IPv4"),
            ({"name": "bad name"}, "/sources/10.42.11.5/update", "name must be"),
            ({"tz": "Mars/Base"}, "/sources/timezone", "unknown timezone"),
        ):
            r = admin.post(url, data=form)
            assert words in r.text and "class=\"error\"" in r.text, (url, words)
        assert "Timezone is now UTC." in admin.post("/sources/timezone", data={"tz": "UTC"}).text
        assert "admin chris: Added ap (10.42.11.5)." in logged, logged
        r = admin.post("/sources/timezone", data={"tz": "x" * 6000})
        flash = re.search(r'<p class="error">(.*?)</p>', r.text, re.S).group(1)
        assert "unknown timezone" in flash and len(flash) <= 320, "an error is cut short: the session is a cookie"
        assert "not a named source" in admin.post("/sources/10.42.11.200/remove").text, "removing what is not there says so"
        admin.post("/sources/add", data={"ip": "10.42.11.9", "name": "other"})
        assert "Removed 10.42.11.9." in admin.post("/sources/10.42.11.9/remove").text
        assert "10.42.11.9" not in cfg.read_text() and "wifi-ap" in cfg.read_text()
        # the pages are for the signed-in admin only
        for url in ("/sources/add", "/sources/timezone", "/sources/10.42.11.5/remove"):
            assert TestClient(app, follow_redirects=False).post(url, data={"ip": "1.1.1.1", "name": "x", "tz": "UTC"}).headers["location"].startswith("/login"), url
            assert client.post(url, headers=H(plain_token), data={"ip": "1.1.1.1", "name": "x"}, follow_redirects=False).status_code == 303
        assert "1.1.1.1" not in cfg.read_text()
        # a folder that cannot be written says so
        saved = sources.CONFIG_PATH
        sources.CONFIG_PATH = Path("/nonexistent-folder/sources.yml")
        try:
            r = admin.post("/sources/add", data={"ip": "10.42.11.8", "name": "x"})
            assert "Could not write" in r.text and "writable" in r.text
        finally:
            sources.CONFIG_PATH = saved
    finally:
        logging.getLogger("loglook").removeHandler(handler)
        time.sleep(0.01)
        cfg.write_text(original)


def test_viewer_form_shows_every_filter_and_short_windows():
    import re

    page = admin.get("/logs?source=ruckus-ap").text
    assert "<details" not in page and "More filters" not in page, "nothing is hidden"
    for name in ("q", "include", "exclude", "ago", "limit", "hours"):
        assert f'name="{name}"' in page, name
    rows = [m.group(1) for m in re.finditer(r'class="form-row" style="--n: (\d)"', page)]
    assert rows == ["3", "3"], "three boxes on the first row, three spread across the second"
    assert 'name="view" value="lines"' in page and '<select name="view"' not in page, "the view is a tab now, kept by a hidden field"
    tabs = re.search(r'<div class="subnav">(.*?)</div>', page, re.S).group(1)
    assert re.findall(r">([^<]+)</a>", tabs) == ["Lines", "Top patterns", "Count by value"]
    assert 'class="active" aria-current="page">Lines<' in tabs, "the view you are on is marked"
    top = re.search(r'<div class="subnav">(.*?)</div>', admin.get("/logs?source=ruckus-ap&hours=0.25&q=abc&view=lines").text, re.S).group(1)
    assert "view=top" in top and "q=abc" in top and "hours=0.25" in top and "source=ruckus-ap" in top, "each tab keeps the search typed so far"
    assert page.index('name="source"') < page.index('name="ago"') < page.index('name="include"') < page.index('name="exclude"') < page.index('name="limit"') < page.index('name="q"'), "Contains is last, on its own line"
    assert page.index('name="q"') < page.index('class="actions form-actions"'), "above the buttons"
    assert '--n: 2' in admin.get("/logs?source=ruckus-ap&view=top").text, "no Lines box in Top patterns: two spread out"
    count = admin.get("/logs?source=ruckus-ap&view=count").text
    assert '--n: 3' in count and 'name="pattern"' in count and 'name="limit"' not in count
    for value, label in (("0.08333333333333333", "5 minutes"), ("0.25", "15 minutes"), ("0.5", "30 minutes"), ("24", "24 hours"), ("336", "14 days")):
        assert f'<option value="{value}" >{label}</option>' in page or f'<option value="{value}" selected>{label}</option>' in page, label
    assert '<option value="24" selected>24 hours</option>' in page, "24 hours by default"
    quarter = admin.get("/logs?source=ruckus-ap&hours=0.25").text
    assert '<option value="0.25" selected>15 minutes</option>' in quarter and quarter.count(" selected>") == 2, "the chosen window is the one selected"
    assert '<option value="3.5" selected>3.5 hours</option>' in admin.get("/logs?source=ruckus-ap&hours=3.5").text, "any other length still works and is shown"
    assert "0.5 minutes" not in page
    short = admin.get("/logs?source=ruckus-ap&hours=0.25&view=lines").text
    assert "lines read" in short
    h = {"Authorization": "Bearer " + tokens.create("windows")[1]}
    assert client.get("/v1/lines?source=ruckus-ap&hours=0.1", headers=h).status_code == 200, "a few minutes is allowed"
    assert client.get("/v1/lines?source=ruckus-ap&hours=0.05", headers=h).status_code == 422, "but not less than five"


def test_viewer_tells_a_normal_limit_from_a_real_cut():
    import re

    from app.services import query

    page = admin.get("/logs?source=ruckus-ap&limit=5").text
    assert "showing the newest 5 of" in page and "stopped reading early" not in page, "more matches than lines shown is not an error"
    page = admin.get("/logs?source=ruckus-ap&limit=500&view=lines").text
    assert re.search(r"showing the newest 500 of \d{3,}", page), "the cap is 500"
    quiet = admin.get("/logs?source=switch&hours=0.25&view=lines").text
    assert "showing the newest" not in quiet and "stopped reading early" not in quiet, "nothing cut: nothing said"
    saved = query.BUDGET_SECONDS
    query.BUDGET_SECONDS = -1
    try:
        for view in ("lines", "top"):
            page = admin.get(f"/logs?source=ruckus-ap&view={view}").text
            assert "stopped reading early" in page and "showing the newest" not in page, view
        assert client.get("/v1/top?source=ruckus-ap", headers={"Authorization": "Bearer " + tokens.create("cut")[1]}).json()["scan_cut"] is True
    finally:
        query.BUDGET_SECONDS = saved
    ok = client.get("/v1/top?source=ruckus-ap", headers={"Authorization": "Bearer " + tokens.create("nocut")[1]}).json()
    assert ok["scan_cut"] is False and ok["truncated"] is False


def test_the_page_has_an_icon():
    for html in (TestClient(app).get("/login").text, admin.get("/logs").text):
        assert '<link rel="icon" href="/static/favicon-2.png?v=' in html
        assert '<link rel="apple-touch-icon" href="/static/apple-touch-icon.png?v=' in html
    for path in ("/static/favicon-2.png", "/static/logo.png", "/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
        r = TestClient(app).get(path)
        assert r.status_code == 200 and r.headers["content-type"] == "image/png" and r.content[:4] == b"\x89PNG", f"{path} is served without a login"


def test_viewer():
    r = admin.get("/logs?source=ruckus-ap&q=status=fail")
    assert r.status_code == 200 and "<mark>status=fail</mark>" in r.text and "1 matched" in r.text
    assert "Menu" in r.text and 'class="active"' in r.text
    r = admin.get("/logs?source=ruckus-ap&include=No%20free%20worker&q=ThreadLimit")
    assert "<mark>No free worker</mark>" in r.text and "<mark>ThreadLimit</mark>" in r.text
    default = admin.get("/logs")
    assert default.status_code == 200 and "pfsense" in default.text and "lines read" in default.text, "no source given: the first one is shown"
    r = admin.get("/logs?source=ruckus-ap&view=top&exclude=disassociated|status=succ|LogoutAdmin")
    assert r.status_code == 200 and "mping" in r.text and "appweb" in r.text
    r = admin.get("/logs?source=ruckus-ap&view=count&pattern=STA%20(%5B0-9a-f:%5D%7B17%7D)")
    assert fx.MAC_BUSY in r.text and "500" in r.text and "505 lines counted" in r.text
    assert "Enter a pattern" in admin.get("/logs?source=ruckus-ap&view=count").text
    r = admin.get("/logs?source=ruckus-ap&include=(")
    assert r.status_code == 400 and "not a valid regular expression" in r.text
    r = admin.get("/logs?source=nope&hours=999999&ago=-5")
    assert r.status_code == 200, "an unknown source falls back; silly numbers are clamped"
    assert admin.get("/logs?source=switch&hours=abc").status_code == 422, "a non-number is refused, not a crash"

    # whatever the logs contain is escaped, never rendered
    (logs / "syslog-10.9.9.7.log").write_text(f"{fx.stamp(fx.LOCAL_NOW - timedelta(minutes=2))} h <img src=x onerror=alert(1)> and <script>alert(2)</script> ok\n")
    time.sleep(0.01)
    cfg.write_text(fx.SOURCES_YML + "  10.9.9.7:    {name: nasty}\n")
    (logs / "syslog-10.9.9.7.log").write_text(f"{fx.stamp(fx.LOCAL_NOW - timedelta(minutes=2))} h <img src=x onerror=alert(1)> ok <script>alert(2)</script>\n")
    plain_view = admin.get("/logs?source=nasty")
    assert "<script>alert" not in plain_view.text and "&lt;script&gt;alert(2)&lt;/script&gt;" in plain_view.text, "escaped when nothing is highlighted"
    r = admin.get("/logs?source=nasty&q=%20ok&include=%3Cimg")
    assert "<script>alert" not in r.text and "<img src=x" not in r.text and "&lt;script&gt;alert(2)&lt;/script&gt;" in r.text and "&lt;img" in r.text, "log text is escaped"
    assert "<mark>&lt;img</mark>" in r.text
    time.sleep(0.01)
    cfg.write_text(fx.SOURCES_YML)


def test_login_pauses_after_too_many_wrong_passwords():
    from app.routers import auth as auth_router
    auth_router._failures.clear()
    other = TestClient(app, follow_redirects=False)
    for _ in range(auth_router.MAX_FAILURES):
        assert other.post("/login", data={"username": "chris", "password": "wrong"}).status_code == 400
    r = other.post("/login", data={"username": "chris", "password": "another-pass1"})
    assert r.status_code == 429 and "Too many" in r.text, "even the right password waits"
    assert other.get("/account").status_code == 303
    clock.now = lambda: fx.NOW + timedelta(minutes=11)
    try:
        assert other.post("/login", data={"username": "chris", "password": "another-pass1"}).status_code == 303, "the pause ends"
    finally:
        clock.now = lambda: fx.NOW
        auth_router._failures.clear()
    assert other.post("/login", data={"username": "nobody", "password": "wrong"}).status_code == 400, "an unknown name looks like a wrong password"


def test_changing_the_password_ends_other_sessions():
    a, b = TestClient(app, follow_redirects=False), TestClient(app, follow_redirects=False)
    for c in (a, b):
        assert c.post("/login", data={"username": "chris", "password": "another-pass1"}).status_code == 303
        assert c.get("/account").status_code == 200
    a.post("/account/password", data={"current_password": "another-pass1", "new_password": "third-pass-12", "new_password_confirm": "third-pass-12"})
    assert a.get("/account").status_code == 200, "the session that changed it stays in"
    assert b.get("/account").status_code == 303, "the other one is signed out"
    a.post("/account/password", data={"current_password": "third-pass-12", "new_password": "another-pass1", "new_password_confirm": "another-pass1"})
    admin.post("/login", data={"username": "chris", "password": "another-pass1"})


def test_odd_numbers_do_not_crash_the_pages():
    assert admin.get("/logs?source=switch&hours=nan&ago=nan").status_code == 200
    assert admin.get("/logs?source=switch&hours=inf").status_code == 200
    page = admin.post("/tokens", data={"name": "huge", "expires_days": "9" * 5000})
    assert page.status_code == 400 and "between 1 and" in page.text
    assert "whole number" in admin.post("/tokens", data={"name": "huge", "expires_days": "1e3"}).text


def main():
    test_tokens()
    test_api()
    test_the_two_planes_stay_apart()
    test_setup_login_password()
    test_tokens_page()
    test_sources_page()
    test_the_nav_flags_sources_that_need_a_look()
    test_naming_devices_in_the_ui_from_a_clean_start()
    test_the_page_has_an_icon()
    test_viewer_form_shows_every_filter_and_short_windows()
    test_viewer_tells_a_normal_limit_from_a_real_cut()
    test_viewer()
    test_login_pauses_after_too_many_wrong_passwords()
    test_changing_the_password_ends_other_sessions()
    test_odd_numbers_do_not_crash_the_pages()
    print("OK: tokens are hashed and read-only, /v1 and the pages stay apart, the viewer escapes what it shows.")


if __name__ == "__main__":
    try:
        main()
    finally:
        shutil.rmtree(data.parent, ignore_errors=True)

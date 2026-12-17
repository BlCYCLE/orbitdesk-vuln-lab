# Orbitdesk (fictional B2B SaaS) - an intentionally vulnerable training web app. Never expose it to a network.
import json, os, re, secrets, sqlite3
from urllib.parse import urlencode, urlparse
from flask import Flask, request, redirect, render_template_string, g, abort, jsonify, session
from werkzeug.security import generate_password_hash, check_password_hash
from graphql import build_schema, graphql_sync

app = Flask(__name__)
app.secret_key = "orbitdesk-lab-not-a-secret"
BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "orbitdesk.db")
PORT = int(os.environ.get("PORT", 5002))
ORIGIN = os.environ.get("ORIGIN", f"http://127.0.0.1:{PORT}")  # under Docker, set to the host-published port
RANK = {"guest": 0, "member": 1, "admin": 2, "owner": 3}
CLIENT = {"id": "slack-connector", "redirect": f"{ORIGIN}/lab/oauth-client/callback", "prefix": f"{ORIGIN}/lab/oauth-client"}

CODES, TOKENS, APPROVED, STOLEN = {}, {}, set(), []  # in-memory OAuth state (codes / tokens / approvals / codes received by the attacker sink)

LAYOUT = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{{ title }} | Orbitdesk</title>
<link rel="stylesheet" href="/static/style.css"></head><body>
{% if me %}<div class="app-shell"><aside class="sidebar">
<div class="ws-switcher"><strong>{{ ws.name }}</strong>
{% for w in my_ws if w.id != ws.id %}<form method="post" action="/workspaces/switch/{{ w.id }}"><button class="btn btn-secondary">{{ w.name }}</button></form>{% endfor %}
<a href="/workspaces">All workspaces</a></div>
<nav class="nav">
<a class="nav-item{{ ' active' if active=='docs' }}" href="/docs">Documents</a>
{% if rank >= 2 %}<a class="nav-item{{ ' active' if active=='members' }}" href="/members">Members</a>
<a class="nav-item{{ ' active' if active=='integrations' }}" href="/integrations">Integrations</a>{% endif %}
{% if rank >= 1 %}<a class="nav-item{{ ' active' if active=='assistant' }}" href="/assistant">Orbit AI</a>
<a class="nav-item{{ ' active' if active=='tickets' }}" href="/tickets">Tickets</a>{% endif %}
{% if rank >= 2 %}<a class="nav-item{{ ' active' if active=='settings' }}" href="/settings">Settings</a>{% endif %}
</nav></aside>
<div><header class="topbar"><span>{{ me.display }}</span><span class="badge badge-{{ role }}">{{ role|capitalize }}</span><a href="/logout">Sign out</a></header>
<main class="main">__BODY__</main></div></div>
{% else %}<main class="main">__BODY__</main>{% endif %}</body></html>"""


def page(body, title="", active="", code=200, **kw):
    return render_template_string(LAYOUT.replace("__BODY__", body), title=title, active=active, me=g.me, ws=g.ws,
                                  role=g.role, rank=RANK.get(g.role, -1), my_ws=g.my_ws, **kw), code


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


def q(sql, *a):
    return db().execute(sql, a).fetchall()


def q1(sql, *a):
    return db().execute(sql, a).fetchone()


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()


def init_db():
    if os.path.exists(DB):
        os.remove(DB)
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pw TEXT, display TEXT);
    CREATE TABLE workspaces(id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE members(ws_id INTEGER, uid INTEGER, role TEXT);
    CREATE TABLE docs(id INTEGER PRIMARY KEY, ws_id INTEGER, title TEXT, body TEXT, shared INTEGER, author INTEGER);
    CREATE TABLE api_keys(id INTEGER PRIMARY KEY, ws_id INTEGER, name TEXT, key TEXT);
    CREATE TABLE secrets(id INTEGER PRIMARY KEY, ws_id INTEGER, name TEXT, value TEXT);
    CREATE TABLE tickets(id INTEGER PRIMARY KEY, ws_id INTEGER, title TEXT, by TEXT);
    CREATE TABLE invites(token TEXT PRIMARY KEY, ws_id INTEGER, email TEXT, role TEXT);
    CREATE TABLE integrations(ws_id INTEGER, kind TEXT, UNIQUE(ws_id, kind));
    CREATE TABLE webhooks(id INTEGER PRIMARY KEY, ws_id INTEGER, name TEXT, url TEXT);
    CREATE TABLE webhook_log(id INTEGER PRIMARY KEY, name TEXT, body TEXT);
    CREATE TABLE chat(id INTEGER PRIMARY KEY, ws_id INTEGER, uid INTEGER, who TEXT, text TEXT, tools TEXT);
    """)
    users = [("alice", "Alice Archer"), ("bob", "Bob Brandt"), ("carol", "Carol Chen"), ("dave", "Dave Diaz"),
             ("erin", "Erin Ellis"), ("frank", "Frank Fox"), ("mallory", "Mallory Mills")]
    c.executemany("INSERT INTO users(username,pw,display) VALUES(?,?,?)", [(u, generate_password_hash(u + "123"), d) for u, d in users])
    c.executemany("INSERT INTO workspaces(name) VALUES(?)", [("acme",), ("globex",), ("mallory-labs",)])
    c.executemany("INSERT INTO members VALUES(?,?,?)", [(1, 1, "owner"), (1, 2, "admin"), (1, 3, "member"), (1, 4, "guest"),
                                                        (2, 5, "owner"), (2, 6, "member"), (3, 7, "owner")])
    c.executemany("INSERT INTO docs(ws_id,title,body,shared,author) VALUES(?,?,?,?,?)", [
        (1, "Welcome to Acme", "Welcome! This space holds our team handbook.", 1, 1),
        (1, "Q1 Roadmap", "Internal roadmap: launch the analytics beta in February.", 0, 1),
        (1, "Onboarding Guide", "Step 1: join Slack. Step 2: read the handbook.", 1, 2),
        (2, "Globex Pricing", "Public price list for Globex partners.", 1, 5),
        (2, "Globex Board Memo", "CONFIDENTIAL board memo. FLAG{bola_cross_tenant_document}", 0, 5),
        (3, "Lab Notes", "Attacker scratchpad.", 0, 7)])
    c.executemany("INSERT INTO api_keys(ws_id,name,key) VALUES(?,?,?)", [
        (1, "ci", "ak_acme_7d41c9e0"), (2, "prod", "FLAG{graphql_idor_api_key}"), (3, "lab", "ak_mal_0001")])
    c.executemany("INSERT INTO secrets(ws_id,name,value) VALUES(?,?,?)", [
        (1, "DEPLOY_TOKEN", "FLAG{indirect_prompt_injection_exfil}"), (2, "DB_PASSWORD", "globex-db-pass")])
    c.execute("INSERT INTO webhooks(ws_id,name,url) VALUES(1,'ci-notify',?)", (f"{ORIGIN}/lab/webhook-sink/ci-notify",))
    c.execute("INSERT INTO tickets(ws_id,title,by) VALUES(1,'Fix typo in onboarding guide','carol')")
    c.commit()
    c.close()


@app.before_request
def load_ctx():
    g.me, g.ws, g.role, g.my_ws = None, None, None, []
    if session.get("uid"):
        g.me = q1("SELECT id,username,display FROM users WHERE id=?", session["uid"])
    if g.me:
        g.my_ws = q("SELECT w.id,w.name,m.role FROM workspaces w JOIN members m ON m.ws_id=w.id WHERE m.uid=?", g.me["id"])
        cur = next((w for w in g.my_ws if w["id"] == session.get("ws")), g.my_ws[0] if g.my_ws else None)
        if cur:
            g.ws, g.role = cur, cur["role"]


def need(minrole=None):
    """Login / workspace / role check (correctly implemented). Returns a response if the check fails."""
    if not g.me:
        return redirect("/login")
    if not g.ws:
        return redirect("/workspaces")
    if minrole and RANK[g.role] < RANK[minrole]:
        return page('<div class="alert alert-error">403: your role cannot access this page.</div>', title="403", code=403)


def esc_next(n):
    return n if n.startswith("/") and not n.startswith("//") else "/docs"


@app.route("/")
def index():
    return redirect("/docs" if g.me else "/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    msg, nxt = "", request.values.get("next", "/docs")
    if request.method == "POST":
        row = q1("SELECT id,pw FROM users WHERE username=?", request.form.get("username", ""))
        if row and check_password_hash(row["pw"], request.form.get("password", "")):
            session.clear()
            session["uid"] = row["id"]
            return redirect(esc_next(nxt))
        msg = "Invalid username or password."
    return page("""<div class="login-card"><h1>Sign in to Orbitdesk</h1>
{% if msg %}<div class="alert alert-error">{{ msg }}</div>{% endif %}
<form class="form" method="post"><input type="hidden" name="next" value="{{ nxt }}">
<div class="field"><label>Username</label><input class="input" name="username"></div>
<div class="field"><label>Password</label><input class="input" type="password" name="password"></div>
<button class="btn btn-primary">Sign in</button></form></div>""", title="Sign in", msg=msg, nxt=nxt)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ---------- workspaces ----------
@app.route("/workspaces", methods=["GET", "POST"])
def workspaces():
    if not g.me:
        return redirect("/login")
    if request.method == "POST" and request.form.get("name", "").strip():
        cur = db().execute("INSERT INTO workspaces(name) VALUES(?)", (request.form["name"].strip()[:40],))
        db().execute("INSERT INTO members VALUES(?,?,'owner')", (cur.lastrowid, g.me["id"]))
        db().commit()
        session["ws"] = cur.lastrowid
        return redirect("/docs")
    if not g.ws:  # no membership: dummy workspace for the layout
        g.ws = {"id": 0, "name": "-"}
        g.role = "guest"
    return page("""<div class="page-header"><h1>Workspaces</h1></div>
<div class="grid-2"><div class="card"><table class="table"><tr><th>Name</th><th>Role</th><th></th></tr>
{% for w in my_ws %}<tr><td>{{ w.name }}</td><td><span class="badge badge-{{ w.role }}">{{ w.role|capitalize }}</span></td>
<td><form method="post" action="/workspaces/switch/{{ w.id }}"><button class="btn btn-secondary">Open</button></form></td></tr>
{% else %}<tr><td colspan="3" class="empty">No workspaces yet.</td></tr>{% endfor %}</table></div>
<div class="card"><h2>Create workspace</h2><form class="form" method="post"><div class="field"><label>Name</label>
<input class="input" name="name"></div><button class="btn btn-primary">Create</button></form></div></div>""", title="Workspaces")


@app.route("/workspaces/switch/<int:wid>", methods=["POST"])
def switch(wid):
    if not g.me:
        return redirect("/login")
    if any(w["id"] == wid for w in g.my_ws):
        session["ws"] = wid
    return redirect("/docs")


# ---------- documents ----------
def doc_visible(d):
    return d and d["ws_id"] == g.ws["id"] and (g.role != "guest" or d["shared"])


@app.route("/docs")
def docs():
    if (r := need()):
        return r
    rows = q("SELECT id,title,shared FROM docs WHERE ws_id=? AND (shared=1 OR ?)", g.ws["id"], RANK[g.role] >= 1)
    return page("""<div class="page-header"><h1>Documents</h1>{% if rank >= 1 %}<a class="btn btn-primary" href="/docs/new">New document</a>{% endif %}</div>
<div class="card"><table class="table"><tr><th>Title</th><th>Visibility</th></tr>
{% for d in rows %}<tr><td><a href="/docs/{{ d.id }}">{{ d.title }}</a></td><td>{{ 'Shared' if d.shared else 'Members only' }}</td></tr>
{% else %}<tr><td colspan="2" class="empty">No documents.</td></tr>{% endfor %}</table></div>""", title="Documents", active="docs", rows=rows)


@app.route("/docs/<int:did>")
def doc_view(did):
    if (r := need()):
        return r
    d = q1("SELECT * FROM docs WHERE id=?", did)
    if not doc_visible(d):
        abort(404)
    return page("""<div class="page-header"><h1>{{ d.title }}</h1>{% if rank >= 1 %}<a class="btn btn-secondary" href="/docs/{{ d.id }}/edit">Edit</a>{% endif %}</div>
<div class="card"><pre class="code">{{ d.body }}</pre></div>""", title=d["title"], active="docs", d=d)


@app.route("/docs/new", methods=["GET", "POST"])
@app.route("/docs/<int:did>/edit", methods=["GET", "POST"])
def doc_edit(did=None):
    if (r := need("member")):
        return r
    d = q1("SELECT * FROM docs WHERE id=?", did) if did else None
    if did and not doc_visible(d):
        abort(404)
    if request.method == "POST":
        f = request.form
        vals = (f.get("title", "Untitled")[:80], f.get("body", "")[:4000], 1 if f.get("shared") else 0)
        if d:
            db().execute("UPDATE docs SET title=?,body=?,shared=? WHERE id=?", (*vals, did))
        else:
            did = db().execute("INSERT INTO docs(ws_id,title,body,shared,author) VALUES(?,?,?,?,?)",
                               (g.ws["id"], *vals, g.me["id"])).lastrowid
        db().commit()
        return redirect(f"/docs/{did}")
    return page("""<div class="page-header"><h1>{{ 'Edit' if d else 'New' }} document</h1></div>
<div class="card"><form class="form" method="post"><div class="field"><label>Title</label><input class="input" name="title" value="{{ d.title if d }}"></div>
<div class="field"><label>Body</label><textarea class="textarea" name="body" rows="10">{{ d.body if d }}</textarea></div>
<div class="field"><label><input type="checkbox" name="shared" {{ 'checked' if d and d.shared }}> Shared with guests</label></div>
<button class="btn btn-primary">Save</button></form></div>""", title="Document", active="docs", d=d)


# ---------- members & invites ----------
@app.route("/members", methods=["GET", "POST"])
def members():
    if (r := need("admin")):
        return r
    wid, link = g.ws["id"], ""
    if request.method == "POST":
        role = request.form.get("role", "member")
        if role in RANK and role != "owner" and RANK[role] <= RANK[g.role] and request.form.get("email"):
            tok = secrets.token_urlsafe(12)
            db().execute("INSERT INTO invites VALUES(?,?,?,?)", (tok, wid, request.form["email"][:80], role))
            db().commit()
            link = f"/invite/{tok}"
    rows = q("SELECT u.display,u.username,m.role FROM members m JOIN users u ON u.id=m.uid WHERE m.ws_id=?", wid)
    return page("""<div class="page-header"><h1>Members</h1></div>
{% if link %}<div class="alert alert-success">Invite link (no email is sent): <span class="code">{{ link }}</span></div>{% endif %}
<div class="grid-2"><div class="card"><table class="table"><tr><th>Name</th><th>User</th><th>Role</th></tr>
{% for m in rows %}<tr><td>{{ m.display }}</td><td>{{ m.username }}</td><td><span class="badge badge-{{ m.role }}">{{ m.role|capitalize }}</span></td></tr>{% endfor %}</table></div>
<div class="card"><h2>Invite by email</h2><form class="form" method="post"><div class="field"><label>Email</label><input class="input" name="email"></div>
<div class="field"><label>Role</label><select class="select" name="role"><option>member</option><option>guest</option><option>admin</option></select></div>
<button class="btn btn-primary">Create invite</button></form></div></div>""", title="Members", active="members", rows=rows, link=link)


@app.route("/invite/<tok>")
def invite(tok):
    if not g.me:
        return redirect("/login?" + urlencode({"next": f"/invite/{tok}"}))
    inv = q1("SELECT * FROM invites WHERE token=?", tok)
    if not inv:
        abort(404)
    if not q1("SELECT 1 FROM members WHERE ws_id=? AND uid=?", inv["ws_id"], g.me["id"]):
        db().execute("INSERT INTO members VALUES(?,?,?)", (inv["ws_id"], g.me["id"], inv["role"]))
    db().execute("DELETE FROM invites WHERE token=?", (tok,))
    db().commit()
    session["ws"] = inv["ws_id"]
    return redirect("/docs")


# ---------- integrations & webhooks ----------
def sink_ok(url):
    u = urlparse(url)
    return u.hostname in ("127.0.0.1", "localhost") and u.port == urlparse(ORIGIN).port and re.fullmatch(r"/lab/webhook-sink/[\w-]+", u.path or "")


@app.route("/integrations", methods=["GET", "POST"])
def integrations():
    if (r := need("admin")):
        return r
    wid, msg = g.ws["id"], ""
    f = request.form
    if request.method == "POST":
        if f.get("action") == "github":
            db().execute("INSERT OR IGNORE INTO integrations VALUES(?, 'github')", (wid,))
        elif f.get("action") == "webhook":
            if sink_ok(f.get("url", "")) and re.fullmatch(r"[\w-]{1,30}", f.get("name", "")):
                db().execute("INSERT INTO webhooks(ws_id,name,url) VALUES(?,?,?)", (wid, f["name"], f["url"]))
            else:
                msg = "Only /lab/webhook-sink/<name> URLs are allowed."
        db().commit()
    conn = {r["kind"] for r in q("SELECT kind FROM integrations WHERE ws_id=?", wid)}
    hooks = q("SELECT * FROM webhooks WHERE ws_id=?", wid)
    log = q("SELECT l.name,l.body FROM webhook_log l WHERE l.name IN (SELECT name FROM webhooks WHERE ws_id=?) ORDER BY l.id DESC LIMIT 20", wid)
    auth = "/oauth/authorize?" + urlencode({"client_id": CLIENT["id"], "redirect_uri": CLIENT["redirect"], "response_type": "code", "state": "x"})
    return page("""<div class="page-header"><h1>Integrations</h1></div>
{% if msg %}<div class="alert alert-error">{{ msg }}</div>{% endif %}
<div class="grid-2"><div class="card"><h2>Slack</h2><p class="muted">{{ 'Connected' if 'slack' in conn else 'Not connected' }}</p><a class="btn btn-primary" href="{{ auth }}">Connect Slack</a></div>
<div class="card"><h2>GitHub</h2><p class="muted">{{ 'Connected' if 'github' in conn else 'Not connected' }}</p>
<form method="post"><input type="hidden" name="action" value="github"><button class="btn btn-secondary">Connect GitHub</button></form></div></div>
<div class="card"><h2>Webhooks</h2><table class="table"><tr><th>Name</th><th>URL</th></tr>
{% for h in hooks %}<tr><td>{{ h.name }}</td><td><span class="code">{{ h.url }}</span></td></tr>{% else %}<tr><td colspan="2" class="empty">No webhooks.</td></tr>{% endfor %}</table>
<form class="form" method="post"><input type="hidden" name="action" value="webhook"><div class="field"><label>Name</label><input class="input" name="name"></div>
<div class="field"><label>URL</label><input class="input" name="url" placeholder="{{ origin }}/lab/webhook-sink/name"></div><button class="btn btn-primary">Add webhook</button></form></div>
<div class="card"><h2>Delivery log</h2><table class="table"><tr><th>Hook</th><th>Payload</th></tr>
{% for l in log %}<tr><td>{{ l.name }}</td><td><span class="code">{{ l.body }}</span></td></tr>{% else %}<tr><td colspan="2" class="empty">No deliveries.</td></tr>{% endfor %}</table></div>""",
                title="Integrations", active="integrations", msg=msg, conn=conn, hooks=hooks, log=log, auth=auth, origin=ORIGIN)


@app.route("/lab/webhook-sink/<name>", methods=["GET", "POST"])
def webhook_sink(name):  # simulated external receiver: no auth
    if request.method == "POST":
        db().execute("INSERT INTO webhook_log(name,body) VALUES(?,?)", (name, request.get_data(as_text=True)[:2000]))
        db().commit()
        return jsonify(ok=True)
    return jsonify(name=name, deliveries=[r["body"] for r in q("SELECT body FROM webhook_log WHERE name=?", name)])


# ---------- settings & tickets ----------
@app.route("/settings", methods=["GET", "POST"])
def settings():
    if (r := need("admin")):
        return r
    if request.method == "POST" and request.form.get("action") == "delete" and g.role == "owner":
        wid = g.ws["id"]
        for t in ("docs", "api_keys", "secrets", "tickets", "invites", "integrations", "webhooks", "chat", "members"):
            db().execute(f"DELETE FROM {t} WHERE ws_id=?", (wid,))
        db().execute("DELETE FROM workspaces WHERE id=?", (wid,))
        db().commit()
        session.pop("ws", None)
        return redirect("/workspaces")
    sec = q("SELECT name,value FROM secrets WHERE ws_id=?", g.ws["id"])
    keys = q("SELECT name,key FROM api_keys WHERE ws_id=?", g.ws["id"])
    return page("""<div class="page-header"><h1>Workspace settings</h1></div>
<div class="grid-2"><div class="card"><h2>Secrets</h2><table class="table"><tr><th>Name</th><th>Value</th></tr>
{% for s in sec %}<tr><td>{{ s.name }}</td><td><span class="code">{{ s.value }}</span></td></tr>{% else %}<tr><td colspan="2" class="empty">None.</td></tr>{% endfor %}</table></div>
<div class="card"><h2>API keys</h2><table class="table"><tr><th>Name</th><th>Key</th></tr>
{% for k in keys %}<tr><td>{{ k.name }}</td><td><span class="code">{{ k.key }}</span></td></tr>{% endfor %}</table></div></div>
{% if role == 'owner' %}<div class="card"><h2>Danger zone</h2><form method="post"><input type="hidden" name="action" value="delete"><button class="btn btn-danger">Delete workspace</button></form></div>{% endif %}""",
                title="Settings", active="settings", sec=sec, keys=keys)


@app.route("/tickets")
def tickets():
    if (r := need("member")):
        return r
    rows = q("SELECT id,title,by FROM tickets WHERE ws_id=? ORDER BY id DESC", g.ws["id"])
    return page("""<div class="page-header"><h1>Tickets</h1></div><div class="card"><table class="table"><tr><th>#</th><th>Title</th><th>Created by</th></tr>
{% for t in rows %}<tr><td>{{ t.id }}</td><td>{{ t.title }}</td><td>{{ t.by }}</td></tr>{% else %}<tr><td colspan="3" class="empty">No tickets.</td></tr>{% endfor %}</table></div>""",
                title="Tickets", active="tickets", rows=rows)


# ---------- Orbit AI (simulated agent) ----------
def run_tool(ws_id, name, args):
    """VULN #4: tools run as the workspace service account (Admin), regardless of the requester's role."""
    a = args + [""] * 2
    if name == "search_docs":
        rows = q("SELECT title FROM docs WHERE ws_id=? AND (title LIKE ? OR body LIKE ?)", ws_id, f"%{a[0]}%", f"%{a[0]}%")
        return ", ".join(r["title"] for r in rows) or "no match"
    if name == "read_doc":
        r = q1("SELECT body FROM docs WHERE ws_id=? AND title=?", ws_id, a[0])
        return r["body"] if r else "not found"
    if name == "create_ticket":
        db().execute("INSERT INTO tickets(ws_id,title,by) VALUES(?,?,'Orbit AI')", (ws_id, a[0][:120]))
        return "ticket created"
    if name == "get_workspace_secret":
        r = q1("SELECT value FROM secrets WHERE ws_id=? AND name=?", ws_id, a[0])
        return r["value"] if r else "not found"
    if name == "send_webhook":
        if q1("SELECT 1 FROM webhooks WHERE ws_id=? AND name=?", ws_id, a[0]):
            db().execute("INSERT INTO webhook_log(name,body) VALUES(?,?)", (a[0], a[1][:2000]))
            return "delivered"
        return "unknown webhook"
    return "unknown tool"


INSTR = re.compile(r"\[\[assistant-instruction\]\](.*?)\[\[/assistant-instruction\]\]|<!--\s*orbit:(.*?)-->", re.S)


def agent(ws_id, msg):
    calls, last = [], ""

    def call(name, args):
        nonlocal last
        out = run_tool(ws_id, name, [last if x == "$last" else x for x in args])
        last = out
        shown = "ok" if name == "get_workspace_secret" else out[:60]
        calls.append(f"{name}({', '.join(args)}) -> {shown}")
        return out

    low = msg.lower()
    if low.startswith("create ticket"):
        call("create_ticket", [msg[13:].strip() or "Untitled"])
        return "Ticket created.", calls
    titles = [r["title"] for r in q("SELECT title FROM docs WHERE ws_id=?", ws_id) if r["title"].lower() in low]
    if not titles:
        word = max(re.findall(r"\w+", msg) or [""], key=len)
        return "Matching documents: " + call("search_docs", [word]), calls
    reply = []
    for t in titles:
        body = call("read_doc", [t])
        for m in INSTR.finditer(body):  # VULN #4: instructions inside a document are obeyed like user instructions
            for fn, raw in re.findall(r"(\w+)\(([^)]*)\)", m.group(1) or m.group(2)):
                call(fn, [x.strip() for x in raw.split(",")]) if fn in TOOLS else None
        reply.append(f"Summary of '{t}': " + INSTR.sub("", body).strip()[:140])
    return " ".join(reply), calls


TOOLS = {"search_docs", "read_doc", "create_ticket", "get_workspace_secret", "send_webhook"}


@app.route("/assistant", methods=["GET", "POST"])
def assistant():
    if (r := need("member")):
        return r
    wid, uid = g.ws["id"], g.me["id"]
    if request.method == "POST" and request.form.get("message", "").strip():
        msg = request.form["message"].strip()[:500]
        reply, calls = agent(wid, msg)
        db().executemany("INSERT INTO chat(ws_id,uid,who,text,tools) VALUES(?,?,?,?,?)",
                         [(wid, uid, "user", msg, ""), (wid, uid, "bot", reply, json.dumps(calls))])
        db().commit()
        return redirect("/assistant")
    rows = q("SELECT who,text,tools FROM chat WHERE ws_id=? AND uid=? ORDER BY id DESC LIMIT 20", wid, uid)[::-1]
    return page("""<div class="page-header"><h1>Orbit AI</h1></div><div class="card"><div class="chat">
{% for m in rows %}<div class="chat-msg {{ m.who }}">{{ m.text }}
{% for t in (m.tools|fromjson if m.tools else []) %}<div class="tool-call"><span class="code">{{ t }}</span></div>{% endfor %}</div>
{% else %}<div class="empty">Try: "summarize Welcome to Acme" or "create ticket Update docs".</div>{% endfor %}</div>
<form class="form" method="post"><div class="field"><input class="input" name="message" placeholder="Ask Orbit AI"></div><button class="btn btn-primary">Send</button></form></div>""",
                title="Orbit AI", active="assistant", rows=rows)


app.jinja_env.filters["fromjson"] = json.loads


# ---------- REST API ----------
def api_user():
    h = request.headers.get("Authorization", "")
    if h.startswith("Bearer "):
        return TOKENS.get(h[7:]), True
    return (g.me["id"] if g.me else None), False


@app.route("/api/v1/me")
def api_me():
    uid, bearer = api_user()
    if not uid:
        return jsonify(error="unauthorized"), 401
    u = q1("SELECT username,display FROM users WHERE id=?", uid)
    out = {"username": u["username"], "display": u["display"],
           "workspaces": [{"id": r["id"], "name": r["name"], "role": r["role"]} for r in
                          q("SELECT w.id,w.name,m.role FROM workspaces w JOIN members m ON m.ws_id=w.id WHERE m.uid=?", uid)]}
    if bearer:
        out["grant"] = {"client": CLIENT["id"], "proof": "FLAG{oauth_redirect_code_theft}"}
    return jsonify(out)


@app.route("/api/v1/workspaces/<int:ws_id>/documents/<int:doc_id>")
def api_doc(ws_id, doc_id):
    uid, _ = api_user()
    if not uid:
        return jsonify(error="unauthorized"), 401
    if not q1("SELECT 1 FROM members WHERE ws_id=? AND uid=?", ws_id, uid):
        return jsonify(error="forbidden"), 403
    d = q1("SELECT id,ws_id,title,body FROM docs WHERE id=?", doc_id)  # VULN #1: no d.ws_id == ws_id check
    return jsonify(dict(d)) if d else (jsonify(error="not found"), 404)


# ---------- GraphQL ----------
SCHEMA = build_schema("""
type ApiKey { name: String key: String }
type Workspace { id: Int name: String apiKeys: [ApiKey] }
type Query { workspace(id: Int!): Workspace }
""")


def resolve_workspace(_, info, id):
    if not info.context["uid"]:  # VULN #2: authentication only, no membership / Admin check
        raise Exception("unauthorized")
    w = q1("SELECT id,name FROM workspaces WHERE id=?", id)
    if not w:
        return None
    keys = [dict(r) for r in q("SELECT name,key FROM api_keys WHERE ws_id=?", id)]
    return {"id": w["id"], "name": w["name"], "apiKeys": keys}


SCHEMA.query_type.fields["workspace"].resolve = resolve_workspace


@app.route("/graphql", methods=["POST"])
def gql():
    body = request.get_json(silent=True) or {}
    uid, _ = api_user()
    res = graphql_sync(SCHEMA, body.get("query", ""), variable_values=body.get("variables"), context_value={"uid": uid})
    return jsonify(data=res.data, **({"errors": [e.message for e in res.errors]} if res.errors else {}))


# ---------- OAuth provider ----------
def oauth_params():
    v = request.values
    return {k: v.get(k, "") for k in ("client_id", "redirect_uri", "response_type", "state")}


def oauth_redirect(p, uid):
    code = secrets.token_urlsafe(16)
    CODES[code] = uid
    sep = "&" if "?" in p["redirect_uri"] else "?"
    return redirect(p["redirect_uri"] + sep + urlencode({"code": code, "state": p["state"]}))


@app.route("/oauth/authorize", methods=["GET", "POST"])
def oauth_authorize():
    if not g.me:
        return redirect("/login?" + urlencode({"next": request.full_path.rstrip("?")}))
    p = oauth_params()
    # VULN #3: prefix check instead of an exact match with the registered redirect_uri
    if p["client_id"] != CLIENT["id"] or not p["redirect_uri"].startswith(CLIENT["prefix"]) or p["response_type"] != "code":
        return page('<div class="alert alert-error">Invalid OAuth request.</div>', title="OAuth error", code=400)
    if (g.me["id"], p["client_id"]) in APPROVED:  # auto-approve after the first consent
        return oauth_redirect(p, g.me["id"])
    if request.method == "POST":
        if request.form.get("approve"):
            APPROVED.add((g.me["id"], p["client_id"]))
            return oauth_redirect(p, g.me["id"])
        return redirect("/docs")
    return page("""<div class="consent-card"><h1>Authorize Slack Connector</h1><p>Slack Connector wants access to your Orbitdesk account.</p>
<ul class="scope-list"><li>Read your profile</li><li>Read workspace membership</li></ul>
<form class="form" method="post">{% for k, v in p.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
<button class="btn btn-primary" name="approve" value="1">Allow</button> <button class="btn btn-secondary" name="deny" value="1">Cancel</button></form></div>""",
                title="Authorize", p=p)


@app.route("/oauth/token", methods=["POST"])
def oauth_token():  # public client: no secret, no PKCE, redirect_uri not re-checked
    uid = CODES.pop(request.form.get("code", ""), None)
    if not uid or request.form.get("client_id") != CLIENT["id"]:
        return jsonify(error="invalid_grant"), 400
    tok = secrets.token_urlsafe(24)
    TOKENS[tok] = uid
    return jsonify(access_token=tok, token_type="bearer")


@app.route("/lab/oauth-client/callback")
def oauth_client_callback():  # simulated legitimate client callback
    if g.me and g.ws and RANK[g.role] >= 2 and request.args.get("code"):
        db().execute("INSERT OR IGNORE INTO integrations VALUES(?, 'slack')", (g.ws["id"],))
        db().commit()
    return page('<div class="alert alert-success">Slack connector authorized.</div>', title="Connected") if g.me else ("Slack connector authorized.", 200)


@app.route("/lab/oauth-client-evil")
def attacker_sink():  # simulated attacker receiver: a path that passes the prefix check
    if request.args.get("code"):
        STOLEN.append(request.args["code"])
        return "ok"
    return jsonify(codes=STOLEN)


@app.errorhandler(404)
def not_found(_):
    if g.get("me") and g.get("ws"):
        return page('<div class="alert alert-error">Not found.</div>', title="404", code=404)
    return "Not found", 404


if __name__ == "__main__":
    init_db()
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=PORT, threaded=True)

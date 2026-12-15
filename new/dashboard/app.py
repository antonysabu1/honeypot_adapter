"""Analytics dashboard for the SSH/Telnet honeypot.

Read-only Flask app that reads from the SQLite store and shows:
  - Overview stats (sessions, events, unique IPs, credential attempts)
  - Top attacker IPs with activity breakdown
  - Captured credentials (every username/password an attacker tried)
  - Top commands run in the fake shell
  - MITRE ATT&CK techniques observed
  - Per-session drill-down: credentials, command timeline, ML stage, attack graph

Run from new/:
  python3 dashboard/app.py [--port 8090]

Requires Flask:
  pip install flask
"""
from __future__ import annotations

import json
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

try:
    from flask import Flask, jsonify, render_template_string, request
except ImportError:
    print("Flask is required: pip install flask")
    sys.exit(1)

from shared.predictor import predict_stage_intent, predict_next_categories
from shared.attack_graph import session_progress

DB_PATH = PROJECT_ROOT / "logs" / "honeypot.db"

app = Flask(__name__)


# ---------------------------------------------------------------------------
# Thread-safe data access
#
# Flask's dev server is multi-threaded. A single shared sqlite3 connection
# created on one thread raises "SQLite objects created in a thread can only be
# used in that same thread" when a request lands on another thread, which is
# what produced intermittent HTTP 500s. Opening a fresh read-only connection
# per query sidesteps that entirely and never touches the honeypot's own
# write-path connection.
# ---------------------------------------------------------------------------

def _query(sql: str, params: tuple = ()) -> list[dict]:
    if not DB_PATH.exists():
        return []
    try:
        conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True,
                               check_same_thread=False, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()
    except sqlite3.Error:
        return []


def _query_one(sql: str, params: tuple = ()) -> dict | None:
    rows = _query(sql, params)
    return rows[0] if rows else None


def _loads(raw) -> dict:
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        val = json.loads(raw)
        return val if isinstance(val, dict) else {}
    except (ValueError, TypeError):
        return {}


# Actions that are protocol plumbing, not attacker commands.
_NON_COMMAND = {
    "connection_established", "connection_closed", "login_attempt",
    "pubkey_attempt", "session_limit_reached",
}


def _duration_str(started_at: str | None, closed_at: str | None) -> str:
    if not started_at:
        return "—"
    try:
        s = datetime.fromisoformat(started_at)
        e = datetime.fromisoformat(closed_at) if closed_at else datetime.now(timezone.utc)
        secs = int((e - s).total_seconds())
        if secs < 60:
            return f"{secs}s"
        if secs < 3600:
            return f"{secs // 60}m {secs % 60}s"
        return f"{secs // 3600}h {(secs % 3600) // 60}m"
    except Exception:
        return "—"


def _safe_prediction(session_id: str):
    try:
        stage, intent, conf = predict_stage_intent(session_id)
        return stage, intent, conf
    except Exception:
        return None, None, 0.0


def _safe_progress(session_id: str) -> dict:
    try:
        return session_progress(session_id)
    except Exception:
        return {"nodes_unlocked": 0, "nodes_total": 0, "nodes": []}


# ---------------------------------------------------------------------------
# Shared CSS / layout
# ---------------------------------------------------------------------------
_CSS = """
  :root{
    --bg:#0b1120; --panel:#131c31; --panel2:#1a2540; --line:#243049;
    --text:#e6edf6; --muted:#8aa0bf; --dim:#5f728f;
    --accent:#4cc9f0; --accent2:#7b61ff; --good:#3ddc97; --warn:#ffb86b; --bad:#ff6b8a;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;
    background:radial-gradient(1200px 600px at 80% -10%,#1b2748 0,var(--bg) 55%);
    color:var(--text);min-height:100vh;padding:0 0 3rem}
  a{color:var(--accent);text-decoration:none}
  a:hover{text-decoration:underline}
  code{font-family:'JetBrains Mono',ui-monospace,Menlo,monospace}
  .wrap{max-width:1200px;margin:0 auto;padding:0 1.25rem}
  header.top{position:sticky;top:0;z-index:10;backdrop-filter:blur(10px);
    background:linear-gradient(90deg,#131c31cc,#0b1120cc);
    border-bottom:1px solid var(--line);padding:.9rem 0;margin-bottom:1.5rem}
  .top .wrap{display:flex;align-items:center;justify-content:space-between;gap:1rem}
  .brand{display:flex;align-items:center;gap:.6rem;font-size:1.25rem;font-weight:700}
  .brand .dot{width:10px;height:10px;border-radius:50%;background:var(--good);
    box-shadow:0 0 12px var(--good);animation:pulse 2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
  .controls{display:flex;align-items:center;gap:1rem;font-size:.8rem;color:var(--muted)}
  .controls label{display:flex;align-items:center;gap:.4rem;cursor:pointer}
  h2{color:var(--muted);font-size:.78rem;text-transform:uppercase;letter-spacing:.12em;
    margin:2rem 0 .75rem;display:flex;align-items:center;gap:.5rem}
  h2::before{content:"";width:4px;height:14px;border-radius:2px;
    background:linear-gradient(var(--accent),var(--accent2))}
  .grid-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:1rem}
  .stat{background:linear-gradient(160deg,var(--panel),var(--panel2));
    border:1px solid var(--line);border-radius:.9rem;padding:1.1rem 1.2rem;
    position:relative;overflow:hidden}
  .stat::after{content:"";position:absolute;right:-20px;top:-20px;width:70px;height:70px;
    border-radius:50%;background:radial-gradient(var(--accent2)33,transparent 70%)}
  .stat .val{font-size:2rem;font-weight:800;letter-spacing:-.02em;
    background:linear-gradient(90deg,var(--accent),#bcdfff);
    -webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}
  .stat .lbl{font-size:.72rem;color:var(--muted);margin-top:.2rem;text-transform:uppercase;letter-spacing:.06em}
  .panel{background:var(--panel);border:1px solid var(--line);border-radius:.9rem;
    overflow:hidden}
  table{width:100%;border-collapse:collapse;font-size:.84rem}
  th{text-align:left;padding:.65rem .9rem;color:var(--dim);font-weight:600;
    text-transform:uppercase;font-size:.68rem;letter-spacing:.06em;
    border-bottom:1px solid var(--line);background:#0f1830}
  td{padding:.55rem .9rem;border-bottom:1px solid #1a2238;vertical-align:middle}
  tr:last-child td{border-bottom:none}
  tbody tr{transition:background .12s}
  tbody tr:hover td{background:#1a2440}
  .empty{padding:1.25rem;color:var(--dim);font-style:italic}
  .badge{display:inline-block;padding:.15rem .55rem;border-radius:9999px;
    font-size:.68rem;font-weight:700;letter-spacing:.02em}
  .b-recon{background:#17315e;color:#bcdcff}
  .b-discovery{background:#0c4a3a;color:#9df5cf}
  .b-credential_access,.b-credential-access{background:#5a3610;color:#ffd79a}
  .b-persistence{background:#3a1f6b;color:#d7c6ff}
  .b-exfiltration{background:#5e1526;color:#ffb3c2}
  .b-lateral_movement{background:#143f52;color:#a8e8ff}
  .b-other,.b-unknown{background:#28344d;color:#9fb2d0}
  .b-ok{background:#0c4a3a;color:#9df5cf}
  .b-fail{background:#5e1526;color:#ffb3c2}
  .b-active{background:#0c4a3a;color:#9df5cf}
  .b-closed{background:#28344d;color:#9fb2d0}
  .b-command_output{background:#17315e;color:#bcdcff}
  .b-command_not_found{background:#4a1f1f;color:#ffb0b0}
  .b-fake_auth_success{background:#0c4a3a;color:#9df5cf}
  .b-auth_failure{background:#5e1526;color:#ffb3c2}
  .b-privilege_escalation{background:#5a3610;color:#ffd79a}
  .b-persistence_attempt{background:#3a1f6b;color:#d7c6ff}
  .b-session_end,.b-banner_sent{background:#28344d;color:#9fb2d0}
  .cred{font-family:'JetBrains Mono',monospace;font-size:.82rem}
  .pw{color:var(--warn)}
  .mono{font-family:'JetBrains Mono',monospace}
  .pill-row{display:flex;gap:.4rem;flex-wrap:wrap}
  .tag{font-size:.72rem;color:var(--dim)}
  .ip{font-family:'JetBrains Mono',monospace;font-weight:600;color:#cfe1ff}
  .two-col{display:grid;grid-template-columns:1fr 1fr;gap:1.25rem}
  @media(max-width:760px){.two-col{grid-template-columns:1fr}}
  .node-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:.5rem}
  .node{padding:.6rem .7rem;border-radius:.6rem;border:1px solid var(--line);font-size:.76rem}
  .node.unlocked{border-color:var(--accent);background:#0c4a6e26}
  .node.locked{color:var(--dim)}
  .meta{display:flex;gap:1.5rem;flex-wrap:wrap;font-size:.86rem;color:var(--muted);
    background:var(--panel);border:1px solid var(--line);border-radius:.9rem;padding:1rem 1.2rem}
  .meta strong{color:var(--text)}
  .pred{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem}
  .pred .val{font-size:1.3rem;font-weight:800;color:var(--accent)}
  .pred .label{font-size:.68rem;color:var(--dim);text-transform:uppercase;letter-spacing:.06em}
  .pred .conf{font-size:.76rem;color:var(--muted)}
  .back{font-size:.84rem;color:var(--muted);margin-bottom:.5rem;display:inline-block}
"""

_REFRESH_JS = """
<script>
(function(){
  var KEY='hp_autorefresh';
  var cb=document.getElementById('autorefresh');
  var timer=null;
  function on(){return localStorage.getItem(KEY)!=='0';}
  function schedule(){ if(timer)clearInterval(timer);
    if(on())timer=setInterval(function(){location.reload();},10000); }
  if(cb){ cb.checked=on();
    cb.addEventListener('change',function(){
      localStorage.setItem(KEY,cb.checked?'1':'0'); schedule(); });
  }
  schedule();
})();
</script>
"""

_INDEX_HTML = """<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Honeypot Dashboard</title><style>""" + _CSS + """</style></head><body>
<header class="top"><div class="wrap">
  <div class="brand"><span class="dot"></span>Honeypot Console
    <span class="tag" style="font-weight:400">SSH · Telnet</span></div>
  <div class="controls">
    <label><input type="checkbox" id="autorefresh"> auto-refresh 10s</label>
    <span class="tag">{{ now }}</span>
  </div>
</div></header>
<div class="wrap">

<div class="grid-stats">
  <div class="stat"><div class="val">{{ stats.total_sessions }}</div><div class="lbl">Sessions</div></div>
  <div class="stat"><div class="val">{{ stats.active_sessions }}</div><div class="lbl">Active now</div></div>
  <div class="stat"><div class="val">{{ stats.total_events }}</div><div class="lbl">Events</div></div>
  <div class="stat"><div class="val">{{ stats.total_ips }}</div><div class="lbl">Unique IPs</div></div>
  <div class="stat"><div class="val">{{ stats.login_attempts }}</div><div class="lbl">Login attempts</div></div>
  <div class="stat"><div class="val">{{ stats.unique_passwords }}</div><div class="lbl">Passwords tried</div></div>
</div>

<div class="two-col">
 <div>
  <h2>Top attacker IPs</h2>
  <div class="panel">
  {% if attacker_ips %}
  <table><thead><tr><th>IP</th><th>Sessions</th><th>Events</th><th>Protocols</th><th>Last seen</th></tr></thead><tbody>
  {% for a in attacker_ips %}
   <tr><td class="ip">{{ a.ip }}</td><td>{{ a.sessions }}</td><td>{{ a.events }}</td>
       <td><span class="pill-row">{% for p in a.protocols %}<span class="badge b-other">{{ p }}</span>{% endfor %}</span></td>
       <td class="tag">{{ a.last_seen[:19] }}</td></tr>
  {% endfor %}
  </tbody></table>
  {% else %}<div class="empty">No attacker traffic yet.</div>{% endif %}
  </div>
 </div>
 <div>
  <h2>Credentials captured</h2>
  <div class="panel">
  {% if credentials %}
  <table><thead><tr><th>Username</th><th>Password</th><th>Tries</th><th>Result</th></tr></thead><tbody>
  {% for c in credentials %}
   <tr><td class="cred">{{ c.username }}</td>
       <td class="cred pw">{{ c.password }}</td>
       <td>{{ c.count }}</td>
       <td><span class="badge {{ 'b-ok' if c.success else 'b-fail' }}">{{ 'accepted' if c.success else 'rejected' }}</span></td></tr>
  {% endfor %}
  </tbody></table>
  {% else %}<div class="empty">No login attempts captured yet.</div>{% endif %}
  </div>
 </div>
</div>

<div class="two-col">
 <div>
  <h2>Top commands</h2>
  <div class="panel">
  {% if top_commands %}
  <table><thead><tr><th>Command</th><th>Count</th></tr></thead><tbody>
  {% for c in top_commands %}<tr><td class="mono">{{ c.action }}</td><td>{{ c.count }}</td></tr>{% endfor %}
  </tbody></table>
  {% else %}<div class="empty">No shell commands run yet.</div>{% endif %}
  </div>
 </div>
 <div>
  <h2>MITRE ATT&CK techniques</h2>
  <div class="panel">
  {% if techniques %}
  <table><thead><tr><th>Technique</th><th>Tactic</th><th>Count</th></tr></thead><tbody>
  {% for t in techniques %}<tr><td><code>{{ t.id }}</code> {{ t.name }}</td>
      <td class="tag">{{ t.tactic }}</td><td>{{ t.count }}</td></tr>{% endfor %}
  </tbody></table>
  {% else %}<div class="empty">No techniques tagged yet.</div>{% endif %}
  </div>
 </div>
</div>

<h2>Recent sessions</h2>
<div class="panel">
{% if recent_sessions %}
<table><thead><tr><th>Session</th><th>IP</th><th>Proto</th><th>User</th><th>Cmds</th><th>Stage</th><th>Duration</th><th>Status</th></tr></thead><tbody>
{% for s in recent_sessions %}
 <tr>
  <td><a href="/session/{{ s.session_id }}">{{ s.session_id[:8] }}…</a></td>
  <td class="ip">{{ s.source_ip }}</td>
  <td>{{ s.protocol }}</td>
  <td class="cred">{{ s.username or '—' }}</td>
  <td>{{ s.request_count }}</td>
  <td><span class="badge b-{{ s.stage or 'unknown' }}">{{ s.stage or '—' }}</span></td>
  <td class="tag">{{ s.duration }}</td>
  <td><span class="badge {{ 'b-active' if not s.closed_at else 'b-closed' }}">{{ 'active' if not s.closed_at else 'closed' }}</span></td>
 </tr>
{% endfor %}
</tbody></table>
{% else %}<div class="empty">No sessions recorded. Connect to the honeypot to generate traffic.</div>{% endif %}
</div>

</div>""" + _REFRESH_JS + """</body></html>"""

_SESSION_HTML = """<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Session {{ session_id[:8] }}… — Honeypot</title><style>""" + _CSS + """</style></head><body>
<header class="top"><div class="wrap">
  <div class="brand"><span class="dot"></span>Session detail</div>
  <div class="controls"><a class="back" href="/">← back to console</a></div>
</div></header>
<div class="wrap">

<div class="meta">
  <span>IP <strong class="ip">{{ session.source_ip }}</strong></span>
  <span>Protocol <strong>{{ session.protocol }}</strong></span>
  <span>User <strong class="cred">{{ session.username or '—' }}</strong></span>
  <span>Started <strong>{{ (session.started_at or '')[:19] }}</strong></span>
  <span>Duration <strong>{{ duration }}</strong></span>
  <span>Commands <strong>{{ session.request_count }}</strong></span>
</div>

<h2>Attacker profile</h2>
<div class="panel" style="padding:1.1rem 1.2rem">
  <div class="pred">
    <div><div class="label">Attack stage</div>
      <div class="val">{{ prediction.stage or 'unknown' }}</div>
      <div class="conf">confidence {{ '%.0f%%' % (prediction.confidence * 100) }}</div></div>
    <div><div class="label">Intent</div><div class="val">{{ prediction.intent or 'unknown' }}</div></div>
    <div><div class="label">Likely next</div>
      <div class="val" style="font-size:.95rem">{{ prediction.next_cats | join(', ') or '—' }}</div></div>
    <div><div class="label">Graph progress</div>
      <div class="val">{{ progress.nodes_unlocked }}/{{ progress.nodes_total }}</div></div>
  </div>
</div>

{% if credentials %}
<h2>Credentials tried ({{ credentials | length }})</h2>
<div class="panel"><table><thead><tr><th>Time</th><th>Username</th><th>Password</th><th>Result</th></tr></thead><tbody>
{% for c in credentials %}
 <tr><td class="tag">{{ c.time }}</td><td class="cred">{{ c.username }}</td>
     <td class="cred pw">{{ c.password }}</td>
     <td><span class="badge {{ 'b-ok' if c.success else 'b-fail' }}">{{ 'accepted' if c.success else 'rejected' }}</span></td></tr>
{% endfor %}
</tbody></table></div>
{% endif %}

{% if progress.nodes %}
<h2>Attack progression</h2>
<div class="node-grid">
{% for node in progress.nodes %}
  <div class="node {{ 'unlocked' if node.unlocked else 'locked' }}">
    {{ '✓' if node.unlocked else '○' }} <strong>{{ node.id }}</strong>
    <div class="tag" style="margin-top:.25rem">{{ node.description }}</div>
    {% if node.mitre %}<div class="tag"><code>{{ node.mitre }}</code></div>{% endif %}
  </div>
{% endfor %}
</div>
{% endif %}

<h2>Command & event timeline</h2>
<div class="panel"><table>
<thead><tr><th>Time</th><th>Action</th><th>Detail</th><th>Response</th><th>MITRE</th></tr></thead><tbody>
{% for ev in events %}
 <tr>
  <td class="tag" style="white-space:nowrap">{{ ev.timestamp[11:19] }}</td>
  <td class="mono">{{ ev.action }}</td>
  <td class="tag mono">{{ ev.detail }}</td>
  <td><span class="badge b-{{ ev.response_type }}">{{ ev.response_type }}</span></td>
  <td class="tag">{% if ev.mitre_attack_id %}<code>{{ ev.mitre_attack_id }}</code> {{ ev.mitre_technique_name }}{% endif %}</td>
 </tr>
{% endfor %}
</tbody></table></div>

</div></body></html>"""


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    all_sessions = _query(
        "SELECT * FROM sessions ORDER BY COALESCE(last_seen, started_at) DESC LIMIT 50"
    )
    for s in all_sessions:
        stage, _, _ = _safe_prediction(s["session_id"])
        s["stage"] = stage
        s["duration"] = _duration_str(s.get("started_at"), s.get("closed_at"))
    active = [s for s in all_sessions if not s.get("closed_at")]

    # Attacker IPs (aggregate across ALL sessions, not just the last 50).
    ip_rows = _query(
        "SELECT source_ip, COUNT(*) AS sessions, "
        "MAX(COALESCE(last_seen, started_at)) AS last_seen "
        "FROM sessions GROUP BY source_ip ORDER BY sessions DESC LIMIT 10"
    )
    ev_by_ip = _query(
        "SELECT s.source_ip AS ip, COUNT(e.event_id) AS events "
        "FROM events e JOIN sessions s ON e.session_id = s.session_id "
        "GROUP BY s.source_ip"
    )
    ev_counts = {r["ip"]: r["events"] for r in ev_by_ip}
    proto_rows = _query("SELECT DISTINCT source_ip, protocol FROM sessions")
    protos = defaultdict(set)
    for r in proto_rows:
        protos[r["source_ip"]].add(r["protocol"])
    attacker_ips = [{
        "ip": r["source_ip"], "sessions": r["sessions"],
        "events": ev_counts.get(r["source_ip"], 0),
        "protocols": sorted(protos.get(r["source_ip"], [])),
        "last_seen": r["last_seen"] or "",
    } for r in ip_rows]

    # Credentials captured — parse login_attempt parameters.
    login_rows = _query(
        "SELECT parameters, status FROM events WHERE action='login_attempt'"
    )
    cred_counter: Counter = Counter()
    cred_success: dict = {}
    for r in login_rows:
        p = _loads(r["parameters"])
        key = (p.get("username", ""), p.get("password", ""))
        cred_counter[key] += 1
        if r["status"] == "authenticated":
            cred_success[key] = True
    credentials = [{
        "username": u or "—", "password": pw if pw != "" else "(empty)",
        "count": n, "success": cred_success.get((u, pw), False),
    } for (u, pw), n in cred_counter.most_common(15)]

    # Top commands (exclude plumbing + login events).
    placeholders = ",".join("?" * len(_NON_COMMAND))
    top_commands = _query(
        f"SELECT action, COUNT(*) AS count FROM events "
        f"WHERE action NOT IN ({placeholders}) "
        f"GROUP BY action ORDER BY count DESC LIMIT 12",
        tuple(_NON_COMMAND),
    )

    # MITRE techniques observed.
    tech_rows = _query(
        "SELECT mitre_attack_id AS id, mitre_technique_name AS name, "
        "mitre_tactic AS tactic, COUNT(*) AS count FROM events "
        "WHERE mitre_attack_id IS NOT NULL AND mitre_attack_id != '' "
        "GROUP BY mitre_attack_id ORDER BY count DESC LIMIT 12"
    )

    distinct_ips = _query_one("SELECT COUNT(DISTINCT source_ip) AS n FROM sessions")
    stats = {
        "total_sessions": (_query_one("SELECT COUNT(*) AS n FROM sessions") or {}).get("n", 0),
        "active_sessions": len(active),
        "total_events": (_query_one("SELECT COUNT(*) AS n FROM events") or {}).get("n", 0),
        "total_ips": (distinct_ips or {}).get("n", 0),
        "login_attempts": len(login_rows),
        "unique_passwords": len({pw for (_, pw) in cred_counter}),
    }

    return render_template_string(
        _INDEX_HTML,
        stats=stats,
        attacker_ips=attacker_ips,
        credentials=credentials,
        top_commands=top_commands,
        techniques=tech_rows,
        recent_sessions=all_sessions,
        now=datetime.now().strftime("%H:%M:%S"),
    )


@app.route("/session/<session_id>")
def session_detail(session_id: str):
    session = _query_one("SELECT * FROM sessions WHERE session_id=?", (session_id,))
    if not session:
        return "Session not found", 404

    raw_events = _query(
        "SELECT timestamp, action, parameters, response_type, status, "
        "mitre_attack_id, mitre_technique_name FROM events "
        "WHERE session_id=? ORDER BY timestamp ASC",
        (session_id,),
    )
    events = []
    credentials = []
    for ev in raw_events:
        params = _loads(ev["parameters"])
        if ev["action"] == "login_attempt":
            credentials.append({
                "time": (ev["timestamp"] or "")[11:19],
                "username": params.get("username", "—"),
                "password": params.get("password", "") or "(empty)",
                "success": ev["status"] == "authenticated",
            })
            detail = f"user={params.get('username','')}"
        elif params:
            detail = " ".join(f"{k}={v}" for k, v in params.items() if k != "args")
            if "args" in params and params["args"]:
                detail = (detail + " " + " ".join(map(str, params["args"]))).strip()
        else:
            detail = ""
        ev["detail"] = detail[:120]
        events.append(ev)

    stage, intent, conf = _safe_prediction(session_id)
    try:
        next_cats = predict_next_categories(session_id, top_k=3)
    except Exception:
        next_cats = []
    progress = _safe_progress(session_id)

    return render_template_string(
        _SESSION_HTML,
        session_id=session_id,
        session=session,
        duration=_duration_str(session.get("started_at"), session.get("closed_at")),
        events=events,
        credentials=credentials,
        prediction={"stage": stage, "intent": intent, "confidence": conf, "next_cats": next_cats},
        progress=progress,
    )


@app.route("/api/sessions")
def api_sessions():
    return jsonify(_query(
        "SELECT session_id, source_ip, protocol, started_at, closed_at, "
        "request_count, username FROM sessions "
        "ORDER BY COALESCE(last_seen, started_at) DESC LIMIT 100"
    ))


@app.route("/api/session/<session_id>")
def api_session(session_id: str):
    session = _query_one("SELECT * FROM sessions WHERE session_id=?", (session_id,))
    if not session:
        return jsonify({"error": "not found"}), 404
    events = _query("SELECT * FROM events WHERE session_id=? ORDER BY timestamp ASC",
                    (session_id,))
    stage, intent, conf = _safe_prediction(session_id)
    return jsonify({
        "session": session, "events": events,
        "ml": {"stage": stage, "intent": intent, "confidence": conf},
        "graph": _safe_progress(session_id),
    })


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()

    print(f"Dashboard at http://{args.host}:{args.port}")
    app.run(host=args.host, port=args.port, debug=False)

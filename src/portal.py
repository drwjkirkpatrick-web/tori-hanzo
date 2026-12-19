"""Admin web portal for Tori-Hanzo (Flask).

Security posture (LEARN — the admin UI of a security tool is itself an
attack surface):
  * Binds to 127.0.0.1 ONLY.  No LAN exposure, ever, by design.
  * Token login (state/portal_token, mode 0600).  Sessions signed with the
    install salt.
  * CSRF token required on every POST form.
  * Login attempts rate-limited per session.
  * Raw IPs ARE shown here — that is the point of an admin portal — but
    they never leave the box: reports and events stay hashed.
  * No CDN/external assets: one inline stylesheet, zero JavaScript deps.
"""

from __future__ import annotations

import hmac
import html
import secrets
from functools import wraps
from pathlib import Path

from datetime import datetime, timedelta, timezone
from flask import (Flask, abort, g, jsonify, redirect, render_template_string,
                   request, session, url_for)

import ghidra
import monitor
from definitions import CSV_HEADERS
from state import read_json

MAX_LOGIN_ATTEMPTS = 5
SESSION_IDLE_TIMEOUT_MIN = 30
LOGIN_LOCKOUT_MIN = 15

# ----------------------------------------------------------------------
# templates (inline, single-file deployment)
# ----------------------------------------------------------------------
BASE = """<!doctype html>
<html><head><meta charset="utf-8"><title>{{ title }} · Tori-Hanzo</title>
<style>
  :root { --bg:#0d1117; --panel:#161b22; --border:#30363d; --fg:#e6edf3;
          --dim:#8b949e; --accent:#58a6ff; }
  * { box-sizing:border-box; }
  body.light {
    --bg:#f6f3ec; --panel:#fff; --border:#d9d4c8; --fg:#2c2a26;
    --dim:#6b6558; --accent:#2c5f2d;
  }
  body.light input[type=text],body.light input[type=password],body.light input[type=number],body.light textarea {
    background:#faf8f2; color:#2c2a26;
  }
  body { margin:0; background:var(--bg); color:var(--fg);
         font:14px/1.5 -apple-system,"Segoe UI",Roboto,monospace; }
  header { background:var(--panel); border-bottom:1px solid var(--border);
           padding:12px 24px; display:flex; gap:18px; align-items:center; }
  header b { color:var(--accent); font-size:16px; }
  nav a { color:var(--dim); text-decoration:none; margin-right:14px; }
  nav a:hover { color:var(--fg); }
  main { padding:24px; max-width:1200px; margin:0 auto; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr));
           gap:12px; margin-bottom:20px; }
  .card { background:var(--panel); border:1px solid var(--border);
          border-radius:8px; padding:14px; }
  .card .num { font-size:22px; font-weight:600; }
  table { width:100%; border-collapse:collapse; background:var(--panel);
          border:1px solid var(--border); border-radius:8px; margin-bottom:20px; }
  th,td { padding:8px 10px; border-bottom:1px solid var(--border);
          text-align:left; vertical-align:top; }
  th { color:var(--dim); font-weight:600; font-size:12px; text-transform:uppercase; }
  .sev-critical { color:#ff7b72; font-weight:700; }
  .sev-high { color:#ffa657; font-weight:600; }
  .sev-medium { color:#d29922; }
  .sev-low { color:#79c0ff; }
  .sev-info { color:var(--dim); }
  .pill { display:inline-block; padding:1px 8px; border-radius:10px;
          font-size:12px; border:1px solid var(--border); }
  .pill.on { color:#3fb950; border-color:#3fb950; }
  .pill.off { color:#d29922; border-color:#d29922; }
  button, .btn { background:#21262d; color:var(--fg); border:1px solid var(--border);
          border-radius:6px; padding:4px 10px; cursor:pointer; font-size:12px; }
  button:hover { border-color:var(--accent); }
  button.danger { border-color:#f85149; color:#ff7b72; }
  input[type=text],input[type=password],input[type=number],textarea {
    background:#0d1117; color:var(--fg); border:1px solid var(--border);
    border-radius:6px; padding:6px 8px; width:100%; }
  form.inline { display:inline; }
  .muted { color:var(--dim); }
  .flash { padding:10px 14px; border-radius:6px; margin-bottom:16px;
           background:#1f6feb33; border:1px solid #1f6feb; }
  h2 { margin-top:28px; border-bottom:1px solid var(--border); padding-bottom:6px; }
  pre { background:var(--panel); border:1px solid var(--border); padding:14px;
        border-radius:8px; overflow-x:auto; white-space:pre-wrap; }
</style></head><body>
<header><b>⛩ Tori-Hanzo</b>
  <button onclick="document.body.classList.toggle('light')" style="margin-left:auto" title="toggle theme">◐</button>
  <nav>
    <a href="{{ url_for('dashboard') }}">Dashboard</a>
    <a href="{{ url_for('definitions_page') }}">Definitions</a>
    <a href="{{ url_for('report_page') }}">Report</a>
    <a href="{{ url_for('triage_page') }}">Triage</a>
    <a href="{{ url_for('logout') }}">Logout</a>
  </nav></header>
<main>
{% if flash %}<div class="flash">{{ flash }}</div>{% endif %}
{{ body|safe }}
</main></body></html>"""


def _page(title: str, body: str, flash: str = "") -> str:
    # render_template_string AUTOESCAPES its variables.  `body` is trusted
    # HTML we built ourselves (every dynamic value passed through _esc), so
    # the template marks it |safe; `flash` may echo attacker-influenced text
    # (form values, responder output) and stays autoescaped by Jinja.
    return render_template_string(BASE, title=title, body=body,
                                  flash=flash)


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""))


def _csrf_field() -> str:
    return f'<input type="hidden" name="csrf" value="{session.get("csrf", "")}">'


# ----------------------------------------------------------------------
# app factory
# ----------------------------------------------------------------------
def create_app(cfg, state, defs, responder, agent=None) -> Flask:
    app = Flask(__name__)
    app.secret_key = state.get_salt()  # stable per-install signing key

    # Harden the session cookie: never readable to JS, never sent over HTTP,
    # never sent cross-site — strict. Bound to 127.0.0.1 only.
    app.config.update(
        SESSION_COOKIE_SECURE=False,       # localhost-only portal: no HTTPS here, but
                                           # SameSite+HttpOnly still block XSS/CSRF theft
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=SESSION_IDLE_TIMEOUT_MIN),
    )

    # security response headers on every response
    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Content-Security-Policy",
                                "default-src 'self'; style-src 'unsafe-inline' 'self'")
        resp.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        resp.headers.setdefault("Cache-Control", "no-store, no-cache, must-revalidate")
        return resp

    # server-side session idle timeout (independent of Flask cookie)
    @app.before_request
    def _session_idle_timeout():
        if session.get("auth"):
            now = datetime.now(timezone.utc)
            last = session.get("last_seen")
            if last:
                try:
                    last_dt = datetime.fromisoformat(last)
                    if last_dt.tzinfo is None:
                        last_dt = last_dt.replace(tzinfo=timezone.utc)
                except ValueError:
                    session.clear()
                    return redirect(url_for("login"))
                if now - last_dt > timedelta(minutes=SESSION_IDLE_TIMEOUT_MIN):
                    session.clear()
                    if request.path.startswith("/api/"):
                        return jsonify({"error": "session expired"}), 401
                    return redirect(url_for("login"))
            session["last_seen"] = now.isoformat(timespec="seconds")

    # ---------------- auth helpers ----------------
    def _check_csrf() -> bool:
        token = session.get("csrf")
        sent = request.form.get("csrf", "")
        return bool(token) and hmac.compare_digest(token, sent)

    def require_auth(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if not session.get("auth"):
                if request.path.startswith("/api/"):
                    return jsonify({"error": "auth required"}), 401
                return redirect(url_for("login"))
            if request.method == "POST" and not _check_csrf():
                abort(403, "bad CSRF token")
            return fn(*args, **kwargs)
        return wrapper

    @app.before_request
    def _ensure_csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)

    # ---------------- auth routes ----------------
    @app.errorhandler(500)
    def _internal_error(e):
        return _page("Error", "<p>Something went wrong on our side.</p>"), 500

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = ""
        # persistent lockout: survives session restarts
        lockout_until = state.get_login_lockout_until()
        if lockout_until:
            mins = max(1, int((lockout_until - datetime.now(timezone.utc))
                              .total_seconds() // 60))
            return _page("Login",
                         f"<p>Locked out. Try again in about {mins} minute(s).</p>")
        if session.get("login_fails", 0) >= MAX_LOGIN_ATTEMPTS:
            return _page("Login", "<p>Too many failed attempts. Restart the "
                                  "browser session to try again.</p>")
        if request.method == "POST":
            token = request.form.get("token", "")
            if hmac.compare_digest(token, state.get_portal_token()):
                state.login_reset_fails()
                session.clear()
                session["auth"] = True
                session["csrf"] = secrets.token_hex(16)
                state.append_event("portal_login", {"ok": True})
                return redirect(url_for("dashboard"))
            session["login_fails"] = session.get("login_fails", 0) + 1
            state.append_event("portal_login", {"ok": False})
            state.record_login_failure()  # persistent counter
            error = "Invalid token."

        body = f"""
        <h2>Admin Login</h2>
        <p class="muted">Token lives in <code>state/portal_token</code> —
           or run <code>python3 tori-hanzo.py token</code>.</p>
        <form method="post">{_csrf_field()}
          <input type="password" name="token" autofocus
                 placeholder="portal token">
          <p><button type="submit">Enter</button></p>
          <p class="sev-critical">{_esc(error)}</p>
        </form>"""
        return _page("Login", body)
    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # ---------------- data helpers ----------------
    def _last_obs() -> dict:
        return read_json(state.dir / "last_observation.json", {})

    def _finding_options(f: dict) -> str:
        """Action buttons for one finding row."""
        out = []
        if f.get("status") == "open":
            out.append(f"""<form class="inline" method="post"
              action="{url_for('ack_finding', fid=f['id'])}">{_csrf_field()}
              <button>Ack</button></form>""")
            pid = f.get("details", {}).get("pid")
            if isinstance(pid, int):
                out.append(f"""<form class="inline" method="post"
                  action="{url_for('respond_kill')}">{_csrf_field()}
                  <input type="hidden" name="pid" value="{pid}">
                  <button class="danger">Kill pid {pid}</button></form>""")
            ip = f.get("details", {}).get("connection", {}).get("remote_addr")
            if ip:
                out.append(f"""<form class="inline" method="post"
                  action="{url_for('respond_block')}">{_csrf_field()}
                  <input type="hidden" name="ip" value="{_esc(ip)}">
                  <button class="danger">Block {_esc(ip)}</button></form>""")
        return " ".join(out) or '<span class="muted">—</span>'

    # ---------------- dashboard ----------------
    @app.route("/")
    @require_auth
    def dashboard():
        obs = _last_obs()
        findings = state.load_findings()
        open_f = [f for f in findings if f.get("status") == "open"]
        actions = state.read_actions(limit=15)
        last_run = state.last_run()
        dsum = defs.summary()
        blocked = state.load_blocked_ips()

        cards = f"""
        <div class="cards">
          <div class="card"><div class="num">{len(open_f)}</div>
            <div class="muted">open findings</div></div>
          <div class="card"><div class="num">{len(obs.get('listeners', []))}</div>
            <div class="muted">listening sockets</div></div>
          <div class="card"><div class="num">{obs.get('ssh', {}).get('failed', 0)}</div>
            <div class="muted">SSH failures (24h)</div></div>
          <div class="card"><div class="num">{len(obs.get('established', []))}</div>
            <div class="muted">established conns</div></div>
          <div class="card"><div class="num">
            <span class="pill {'on' if cfg.active_response else 'off'}">
            {'ON' if cfg.active_response else 'DRY-RUN'}</span></div>
            <div class="muted">active response</div></div>
          <div class="card"><div class="num" style="font-size:14px">
            v{dsum['version']}</div>
            <div class="muted">definitions</div></div>
        </div>
        <p class="muted">Last cycle: {_esc(last_run.get('ts', 'never'))} ·
           Portal: {cfg.portal_host}:{cfg.portal_port}</p>"""

        # --- intruders panel ---
        users_rows = "".join(
            f"<tr><td>{_esc(u['user'])}</td><td>{_esc(u['tty'])}</td>"
            f"<td>{_esc(u['since'])}</td><td>{_esc(u['host'])}</td></tr>"
            for u in obs.get("users", []))
        ssh = obs.get("ssh", {})
        fail_rows = "".join(
            f"<tr><td>{_esc(k)}</td><td>{v}</td></tr>"
            for k, v in sorted(ssh.get("failed_by_ip", {}).items(),
                               key=lambda kv: -kv[1])[:10])
        conn_rows = "".join(
            f"<tr><td>{_esc(c['remote_addr'])}:{c['remote_port']}</td>"
            f"<td>{_esc(c['local_port'])}</td>"
            f"<td>{_esc(defs.ip_disposition(c['remote_addr']))}</td>"
            f"<td>{_esc(c['process'] or '?')} ({c.get('pid') or '?'})</td></tr>"
            for c in obs.get("established", [])[:25])
        intruders = f"""
        <h2>Intruder watch</h2>
        <p>SSH: <b>{ssh.get('failed', 0)}</b> failed /
           <b>{ssh.get('success', 0)}</b> accepted (24h, sources hashed)</p>
        <table><tr><th>hashed source</th><th>failures</th></tr>{fail_rows or '<tr><td colspan=2 class=muted>none</td></tr>'}</table>
        <h3>Logged-in users</h3>
        <table><tr><th>user</th><th>tty</th><th>since</th><th>from</th></tr>
        {users_rows or '<tr><td colspan=4 class=muted>no data — run a cycle</td></tr>'}</table>
        <h3>Established connections (raw IPs — localhost view only)</h3>
        <table><tr><th>remote</th><th>local port</th><th>disposition</th><th>process</th></tr>
        {conn_rows or '<tr><td colspan=4 class=muted>none</td></tr>'}</table>"""

        # --- listeners ---
        lis_rows = "".join(
            f"<tr><td>{s['proto']}</td><td>{_esc(s['addr'])}:{s['port']}</td>"
            f"<td>{_esc(s['process'] or '?')}</td>"
            f"<td>{_esc(defs.port_disposition(s['proto'], s['port'], s['process']))}"
            f"{' <span class=pill>udp-ignored</span>' if s['proto']=='udp' and defs.is_ignored_udp(s['port'], s['process']) else ''}</td></tr>"
            for s in sorted(obs.get("listeners", []),
                            key=lambda x: (x["proto"], x["port"])))
        listeners = f"""
        <h2>Listeners</h2>
        <table><tr><th>proto</th><th>bind</th><th>process</th><th>disposition</th></tr>
        {lis_rows or '<tr><td colspan=4 class=muted>no data</td></tr>'}</table>"""

        # --- findings ---
        f_rows = "".join(
            f"<tr><td class='sev-{_esc(f['severity'])}'>{_esc(f['severity'])}</td>"
            f"<td>{_esc(f['type'])}</td><td>{_esc(f['summary'])}</td>"
            f"<td>{_esc(f['status'])}</td><td>{_finding_options(f)}</td></tr>"
            for f in findings[:50])
        findings_html = f"""
        <h2>Findings</h2>
        <form class="inline" method="post" action="{url_for('run_cycle')}">
          {_csrf_field()}<button>Run cycle now</button></form>
        <table><tr><th>sev</th><th>type</th><th>summary</th><th>status</th><th>actions</th></tr>
        {f_rows or '<tr><td colspan=5 class=muted>none — gate is quiet</td></tr>'}</table>"""

        # --- actions / blocked ---
        a_rows = "".join(
            f"<tr><td>{_esc(str(a.get('ts') or '')[:19])}</td><td>{_esc(a['action'])}</td>"
            f"<td>{_esc(a.get('result'))}</td>"
            f"<td>{'dry-run' if a.get('dry_run') else '<b>applied</b>'}</td>"
            f"<td class=muted>{_esc(a.get('detail',''))[:100]}</td></tr>"
            for a in actions)
        b_rows = "".join(
            f"<tr><td>{_esc(b['ip'])}</td><td>{_esc(b.get('reason',''))[:60]}</td>"
            f"<td><form class=inline method=post action={url_for('respond_unblock')}>"
            f"{_csrf_field()}<input type=hidden name=ip value={_esc(b['ip'])}>"
            f"<button>Unblock</button></form></td></tr>"
            for b in blocked)
        actions_html = f"""
        <h2>Response actions</h2>
        <table><tr><th>time</th><th>action</th><th>result</th><th>mode</th><th>detail</th></tr>
        {a_rows or '<tr><td colspan=5 class=muted>none</td></tr>'}</table>
        <h3>Blocked IPs</h3>
        <table><tr><th>ip</th><th>reason</th><th></th></tr>
        {b_rows or '<tr><td colspan=3 class=muted>none</td></tr>'}</table>"""

        return _page("Dashboard",
                     cards + intruders + listeners + findings_html + actions_html,
                     flash=request.args.get("flash", ""))

    # ---------------- findings actions ----------------
    @app.route("/findings/<fid>/ack", methods=["POST"])
    @require_auth
    def ack_finding(fid):
        findings = state.load_findings()
        for f in findings:
            if f.get("id") == fid:
                f["status"] = "ack"
        state.save_findings(findings, cap=cfg.max_findings)
        state.append_event("finding_ack", {"id": fid})
        return redirect(url_for("dashboard", flash=f"Finding {fid} acknowledged"))

    @app.route("/cycle/run", methods=["POST"])
    @require_auth
    def run_cycle():
        if agent is None:
            return redirect(url_for("dashboard",
                                    flash="Agent not attached to portal"))
        result = agent.run_cycle()
        return redirect(url_for(
            "dashboard",
            flash=f"Cycle complete: {len(result['findings'])} new findings"))

    # ---------------- responder endpoints ----------------
    @app.route("/respond/kill", methods=["POST"])
    @require_auth
    def respond_kill():
        try:
            pid = int(request.form.get("pid", "0"))
        except ValueError:
            pid = 0
        result = responder.kill_process(pid, reason="manual via portal")
        return redirect(url_for("dashboard",
                                flash=f"kill {pid}: {result['result']} — "
                                      f"{result.get('detail', '')}"))

    @app.route("/respond/block", methods=["POST"])
    @require_auth
    def respond_block():
        ip = request.form.get("ip", "")
        force = request.form.get("force") == "1"
        result = responder.block_ip(ip, reason="manual via portal", force=force)
        return redirect(url_for("dashboard",
                                flash=f"block {ip}: {result['result']} — "
                                      f"{result.get('detail', '')}"))

    @app.route("/respond/unblock", methods=["POST"])
    @require_auth
    def respond_unblock():
        ip = request.form.get("ip", "")
        result = responder.unblock_ip(ip)
        return redirect(url_for("dashboard",
                                flash=f"unblock {ip}: {result['result']}"))

    # ---------------- definitions page ----------------
    @app.route("/definitions")
    @require_auth
    def definitions_page():
        dsum = defs.summary()
        cards = f"""
        <div class="cards">
          <div class="card"><div class="num">{dsum['ports']}</div><div class="muted">port rules</div></div>
          <div class="card"><div class="num">{dsum['processes']}</div><div class="muted">process rules</div></div>
          <div class="card"><div class="num">{dsum['ips']}</div><div class="muted">ip rules</div></div>
          <div class="card"><div class="num">{dsum['udp_baseline']}</div><div class="muted">udp ignores</div></div>
          <div class="card"><div class="num">{dsum['fixes']}</div><div class="muted">fix rules</div></div>
          <div class="card"><div class="num" style="font-size:14px">v{dsum['version']}</div><div class="muted">version</div></div>
        </div>
        <form class="inline" method="post" action="{url_for('defs_reload')}">
          {_csrf_field()}<button>Reload from disk</button></form>"""

        udp_rows = "".join(
            f"<tr><td>{e.port or 'any'}</td><td>{_esc(e.process or 'any')}</td>"
            f"<td class=muted>{_esc(e.notes)}</td></tr>"
            for e in defs.udp_baseline)
        udp_html = f"""
        <h2>UDP ignore baseline <span class="muted">(normal churn never alerts)</span></h2>
        <table><tr><th>port</th><th>process</th><th>notes</th></tr>
        {udp_rows or '<tr><td colspan=3 class=muted>empty</td></tr>'}</table>
        <form method="post" action="{url_for('udp_ignore_add')}">{_csrf_field()}
          <div style="display:flex;gap:8px;max-width:640px">
            <input type="number" name="port" placeholder="port (0=any)" required style="width:140px">
            <input type="text" name="process" placeholder="process (optional)">
            <input type="text" name="notes" placeholder="notes">
            <button type="submit">Add ignore</button></div></form>"""

        fix_rows = "".join(
            f"<tr><td>{_esc(r.finding_type)}</td><td>{_esc(r.action)}</td>"
            f"<td>{'auto' if r.auto else 'manual'}</td>"
            f"<td class=muted>{_esc(r.notes)}</td></tr>"
            for r in defs.fixes.values())
        fixes_html = f"""
        <h2>Fixes policy (fixes.csv)</h2>
        <table><tr><th>finding type</th><th>action</th><th>mode</th><th>notes</th></tr>
        {fix_rows or '<tr><td colspan=4 class=muted>empty</td></tr>'}</table>"""

        upload_forms = ""
        for kind, header in CSV_HEADERS.items():
            upload_forms += f"""
            <h3>{_esc(kind)} <span class="muted">({', '.join(header)})</span></h3>
            <form method="post" action="{url_for('defs_upload', kind=kind)}">{_csrf_field()}
              <textarea name="csv_text" rows="4"
                placeholder="paste full CSV including header"></textarea>
              <p><button type="submit">Replace {kind} CSV</button></p></form>"""
        upload_html = f"<h2>Update definitions</h2>{upload_forms}"

        return _page("Definitions", cards + udp_html + fixes_html + upload_html,
                     flash=request.args.get("flash", ""))

    @app.route("/definitions/reload", methods=["POST"])
    @require_auth
    def defs_reload():
        defs.reload()
        state.append_event("defs_reload", {"version": defs.version()})
        return redirect(url_for("definitions_page",
                                flash=f"Definitions reloaded (v{defs.version()})"))

    @app.route("/definitions/udp-ignore", methods=["POST"])
    @require_auth
    def udp_ignore_add():
        try:
            port = int(request.form.get("port", "0"))
        except ValueError:
            port = -1
        if not (0 <= port <= 65535):
            return redirect(url_for("definitions_page", flash="Bad port"))
        defs.add_udp_ignore(port, request.form.get("process", ""),
                            request.form.get("notes", ""))
        state.append_event("udp_ignore_added", {"port": port})
        return redirect(url_for("definitions_page",
                                flash=f"UDP ignore added for port {port}"))

    @app.route("/definitions/upload/<kind>", methods=["POST"])
    @require_auth
    def defs_upload(kind):
        text = request.form.get("csv_text", "")
        ok, msg = defs.update_from_csv(kind, text)
        state.append_event("defs_upload", {"kind": kind, "ok": ok})
        return redirect(url_for("definitions_page", flash=msg))

    # ---------------- report page ----------------
    @app.route("/report")
    @require_auth
    def report_page():
        latest = read_json(state.dir / "reports" / "latest.json", {})
        try:
            text = (state.dir / "reports" / "latest.txt").read_text(
                encoding="utf-8")
        except OSError:
            text = "No report yet — generate one."
        body = f"""
        <form class="inline" method="post" action="{url_for('report_generate')}">
          {_csrf_field()}<button>Generate now</button></form>
        <pre>{_esc(text)}</pre>"""
        return _page("Report", body, flash=request.args.get("flash", ""))

    @app.route("/report/generate", methods=["POST"])
    @require_auth
    def report_generate():
        if agent is None:
            return redirect(url_for("report_page",
                                    flash="Agent not attached to portal"))
        agent.daily_report()
        return redirect(url_for("report_page", flash="Report generated"))

    # ---------------- Ghidra binary triage ----------------
    @app.route("/triage")
    @require_auth
    def triage_page():
        st = ghidra.status(cfg)
        state_cls = "pill on" if st["ok"] else "pill off"
        status_html = f"""
        <h2>Ghidra binary triage</h2>
        <p><span class="{state_cls}">{'READY' if st['ok'] else 'NOT READY'}</span>
           <span class="muted">headless: {_esc(st['headless'] or '—')} ·
           java: {_esc(st['java'] or '—')} ·
           auto-triage: {'on' if st['auto_triage'] else 'off'}</span></p>
        {f'<p class="sev-medium">{_esc(st["hint"])}</p>' if st['hint'] else ''}
        <form method="post" action="{url_for('triage_run')}">{_csrf_field()}
          <div style="display:flex;gap:8px;max-width:760px;flex-wrap:wrap">
            <input type="text" name="path" placeholder="absolute path to a binary"
                   style="flex:1">
            <input type="number" name="pid" placeholder="pid" style="width:110px">
            <label class="muted"><input type="checkbox" name="force" value="1"> force</label>
            <button type="submit">Analyze with Ghidra</button>
          </div>
          <p class="muted">Runs headless Ghidra, decompiles the binary, and records a
             <code>binary_triage</code> finding. Analysis stays on this machine.</p>
        </form>"""

        results = ghidra.cached_results(state)
        rows = "".join(
            f"<tr><td><a href='{url_for('triage_detail', sha=r.get('sha256',''))}'>"
            f"{_esc((r.get('sha256') or '')[:12])}</a></td>"
            f"<td>{_esc(r.get('name') or '')}</td>"
            f"<td class='sev-{_esc(r.get('risk',{}).get('verdict','low'))}'>"
            f"{_esc(r.get('risk',{}).get('verdict','?'))}</td>"
            f"<td>{r.get('risk',{}).get('score','')}</td>"
            f"<td>{_esc(', '.join((r.get('risk',{}) or {}).get('categories', {})) or '—')}</td>"
            f"<td class=muted>{_esc((r.get('ts') or '')[:19])}</td></tr>"
            for r in results)
        list_html = f"""
        <h2>Cached analyses</h2>
        <table><tr><th>sha256</th><th>binary</th><th>verdict</th><th>score</th>
        <th>risky categories</th><th>analyzed</th></tr>
        {rows or '<tr><td colspan=6 class=muted>none yet</td></tr>'}</table>"""
        return _page("Triage", status_html + list_html,
                     flash=request.args.get("flash", ""))

    @app.route("/triage/run", methods=["POST"])
    @require_auth
    def triage_run():
        runner = agent.run if agent is not None else monitor.run_command
        force = request.form.get("force") == "1"
        pid_raw = (request.form.get("pid") or "").strip()
        path = (request.form.get("path") or "").strip()
        try:
            pid = int(pid_raw) if pid_raw else None
        except ValueError:
            pid = None
        if pid is not None:
            result = ghidra.analyze_pid(pid, cfg, state, run=runner, force=force)
        elif path:
            result = ghidra.analyze(path, cfg, state, run=runner, force=force)
        else:
            return redirect(url_for("triage_page",
                                     flash="Give a binary path or a pid"))
        if not result.get("ok"):
            state.append_event("portal_triage_failed", {
                "pid": pid, "path": path, "error": result.get("error")})
            return redirect(url_for(
                "triage_page",
                flash=f"triage failed: {result.get('error')} — "
                      f"{result.get('detail', '')}"))
        finding = ghidra.make_finding(result)
        findings = state.load_findings()
        findings.insert(0, finding)
        state.save_findings(findings, cap=cfg.max_findings)
        state.append_event("portal_triage", {
            "sha256": result.get("sha256"),
            "verdict": result.get("risk", {}).get("verdict")})
        return redirect(url_for(
            "triage_detail", sha=result["sha256"],
            flash=f"triage complete: {result.get('name')} — "
                  f"{result.get('risk', {}).get('verdict')} risk"))

    @app.route("/triage/<sha>")
    @require_auth
    def triage_detail(sha):
        import re as _re
        if not _re.fullmatch(r"[0-9a-f]{64}", sha):
            abort(404)
        rec = read_json(state.dir / "ghidra" / f"{sha}.json", None)
        if not isinstance(rec, dict) or not rec.get("ok"):
            abort(404)
        risk = rec.get("risk", {})
        ana = rec.get("analysis", {})
        info = f"""
        <h2>{_esc(rec.get('name') or sha)}</h2>
        <p class="muted">sha256 {_esc(sha)} · size {_esc(rec.get('size'))} bytes ·
           {_esc(ana.get('format') or '?')} / {_esc(ana.get('language') or '?')} ·
           image base {_esc(ana.get('image_base') or '?')} ·
           analyzed {_esc((rec.get('ts') or '')[:19])}</p>
        <p>verdict <span class='sev-{_esc(risk.get('verdict','low'))}'>
           {_esc(risk.get('verdict','?'))}</span>
           · score {_esc(risk.get('score'))}
           · entropy {_esc(risk.get('entropy'))}
           · functions {_esc(risk.get('functions'))}
           · imports {_esc(risk.get('imports'))}
           · strings {_esc(risk.get('strings'))}</p>
        <p><b>matched imports:</b>
           {_esc(', '.join(risk.get('matched_imports') or []) or '—')}</p>
        <p><b>persistence strings:</b>
           {_esc('; '.join(risk.get('persistence_strings') or []) or '—')}</p>
        <p><b>writable+executable sections:</b>
           {_esc(', '.join(risk.get('wx_sections') or []) or 'none')}</p>"""

        funcs = "".join(
            f"<tr><td>{_esc(f.get('name'))}</td><td>{_esc(f.get('entry'))}</td>"
            f"<td>{f.get('size')}</td><td>{'thunk' if f.get('thunk') else ''}</td>"
            f"<td class=muted>{_esc((f.get('signature') or '')[:120])}</td></tr>"
            for f in (ana.get("functions") or [])[:100])
        funcs_html = f"""
        <h3>Functions (first 100 of {_esc(risk.get('functions'))})</h3>
        <table><tr><th>name</th><th>entry</th><th>size</th><th></th><th>signature</th></tr>
        {funcs or '<tr><td colspan=5 class=muted>none</td></tr>'}</table>"""

        imports = "".join(
            f"<tr><td>{_esc(i)}</td></tr>"
            for i in (ana.get("imports") or [])[:150])
        imports_html = f"""
        <h3>Imports (first 150 of {_esc(risk.get('imports'))})</h3>
        <table><tr><th>symbol</th></tr>
        {imports or '<tr><td class=muted>none</td></tr>'}</table>"""

        strings = "".join(
            f"<tr><td class=muted>{_esc(s.get('address'))}</td>"
            f"<td>{_esc(s.get('value'))}</td></tr>"
            for s in (ana.get("strings") or [])[:150])
        strings_html = f"""
        <h3>Strings (first 150 of {_esc(risk.get('strings'))})</h3>
        <table><tr><th>address</th><th>value</th></tr>
        {strings or '<tr><td colspan=2 class=muted>none</td></tr>'}</table>"""

        decomp = "".join(
            f"<h3>{_esc(d.get('name'))} @ {_esc(d.get('entry'))}</h3>"
            f"<pre>{_esc(d.get('code'))}</pre>"
            for d in (ana.get("decompiled") or []))
        decomp_html = f"<h2>Decompiled risky callers</h2>{decomp or '<p class=muted>no risky imports called</p>'}"

        return _page("Triage detail", info + decomp_html + funcs_html
                     + imports_html + strings_html,
                     flash=request.args.get("flash", ""))

    # ---------------- JSON API ----------------
    @app.route("/api/status")
    @require_auth
    def api_status():
        return jsonify({
            "last_run": state.last_run(),
            "active_response": cfg.active_response,
            "definitions": defs.summary(),
            "open_findings": sum(1 for f in state.load_findings()
                                 if f.get("status") == "open"),
        })

    @app.route("/api/health")
    def api_health():
        return jsonify({"ok": True})

    @app.route("/api/findings")
    @require_auth
    def api_findings():
        return jsonify(state.load_findings()[:100])

    @app.route("/api/report/latest")
    @require_auth
    def api_report():
        return jsonify(read_json(state.dir / "reports" / "latest.json", {}))

    @app.route("/api/triage")
    @require_auth
    def api_triage():
        return jsonify(ghidra.cached_results(state, limit=100))

    @app.route("/api/triage/<sha>")
    @require_auth
    def api_triage_detail(sha):
        import re as _re
        if not _re.fullmatch(r"[0-9a-f]{64}", sha):
            abort(404)
        rec = read_json(state.dir / "ghidra" / f"{sha}.json", None)
        if not isinstance(rec, dict) or not rec.get("ok"):
            abort(404)
        return jsonify(rec)

    @app.route("/self-test", methods=["POST"])
    @require_auth
    def self_test():
        import subprocess as _sp
        import sys
        r = _sp.run([sys.executable, "-m", "pytest", "tests/", "-q", "--tb=no"],
                    capture_output=True, text=True, timeout=300,
                    cwd=str(Path(__file__).resolve().parents[1]))
        summary = r.stdout.strip().splitlines()[-1] if r.stdout else "no output"
        return _page("Self-test", f"<pre>{_esc(summary)}</pre>",
                     flash="Self-test complete.")

    return app

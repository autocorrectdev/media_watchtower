"""Media Watchtower web layer: pages, session auth and the JSON API."""

import os
import secrets
import time
from functools import wraps

import json

from flask import (Flask, Response, jsonify, redirect, render_template,
                   request, session, url_for)

from core import auth
from core.engine import (APP_VERSION, BASE_DIR, RUNTIME, TRUSTED_TYPES,
                         add_event, apply_update, check_for_update,
                         control_service, diagnose_service, load_local_vault,
                         restart_watchtower, run_infrastructure_poll,
                         save_local_vault, send_discord, service_controllable,
                         stop_watchtower, summary_status)

web_app = Flask(__name__, template_folder="templates")

# ---------------------------------------------------------------- secret key

_SECRET_FILE = os.path.join(BASE_DIR, ".watchtower_secret")


def _load_secret_key():
    if os.path.exists(_SECRET_FILE):
        with open(_SECRET_FILE) as f:
            key = f.read().strip()
        if key:
            return key
    key = secrets.token_hex(32)
    with open(_SECRET_FILE, "w") as f:
        f.write(key)
    try:
        os.chmod(_SECRET_FILE, 0o600)
    except OSError:
        pass
    return key


web_app.secret_key = _load_secret_key()
web_app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")

# ------------------------------------------------------------- login lockout

_failed_logins = {}
LOCKOUT_THRESHOLD = 5
LOCKOUT_WINDOW_SEC = 300


def _login_locked(key):
    attempts = [t for t in _failed_logins.get(key, [])
                if time.time() - t < LOCKOUT_WINDOW_SEC]
    _failed_logins[key] = attempts
    return len(attempts) >= LOCKOUT_THRESHOLD


def _record_failed_login(key):
    _failed_logins.setdefault(key, []).append(time.time())


# ------------------------------------------------------------------ helpers

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        if session.get("role") != "Admin":
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


def _installed_or_redirect(vault):
    if not vault.get("is_installed"):
        return redirect(url_for("install"))
    return None


# -------------------------------------------------------------------- pages

@web_app.route("/")
@web_app.route("/dashboard")
@login_required
def dashboard():
    vault = load_local_vault()
    gate = _installed_or_redirect(vault)
    if gate:
        return gate
    return render_template("index.html", config=vault, view="dash",
                           version=APP_VERSION)


@web_app.route("/install", methods=["GET", "POST"])
def install():
    vault = load_local_vault()
    if vault.get("is_installed"):
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        error = auth.password_policy_error(password)
        if not username:
            error = "A username is required."
        if error is None:
            vault["users"][username] = {
                "password": auth.hash_password(password),
                "role": "Admin",
                "pfp": (request.form.get("pfp") or "").strip(),
            }
            vault["custom_logo_url"] = (request.form.get("logo") or "").strip()
            vault["is_installed"] = True
            add_event(vault, "setup", f"Watchtower installed. Admin account '{username}' created.")
            save_local_vault(vault)
            return redirect(url_for("login"))
    from core.engine import CONFIG_FILE
    return render_template("install.html", config=vault, view="install",
                           path=os.path.abspath(CONFIG_FILE), error=error,
                           version=APP_VERSION)


@web_app.route("/login", methods=["GET", "POST"])
def login():
    vault = load_local_vault()
    gate = _installed_or_redirect(vault)
    if gate:
        return gate
    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        key = f"{request.remote_addr}:{username}"
        if _login_locked(key):
            error = "Too many failed attempts. Wait a few minutes and try again."
        else:
            record = vault["users"].get(username)
            ok, upgrade = (auth.verify_password(record["password"], password)
                           if record else (False, False))
            if ok:
                if upgrade:  # legacy salted SHA-256 -> bcrypt, silently
                    record["password"] = auth.hash_password(password)
                    save_local_vault(vault)
                _failed_logins.pop(key, None)
                session["user"] = username
                session["role"] = record["role"]
                session["pfp"] = record.get("pfp", "")
                return redirect(url_for("dashboard"))
            _record_failed_login(key)
            error = "Invalid username or password."
    return render_template("login.html", config=vault, view="login",
                           error=error, version=APP_VERSION)


@web_app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@web_app.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    vault = load_local_vault()
    gate = _installed_or_redirect(vault)
    if gate:
        return gate
    notice = None
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "global":
            vault["custom_logo_url"] = (request.form.get("logo") or "").strip()
            try:
                vault["global_check_interval"] = max(
                    10, int(request.form.get("interval") or 30))
            except ValueError:
                pass
            vault["settings"]["webhook_url"] = (request.form.get("webhook") or "").strip()
            vault["settings"]["self_heal"] = "self_heal" in request.form
            vault["settings"]["digest_enabled"] = "digest_on" in request.form
            try:
                vault["settings"]["digest_hour"] = min(23, max(0, int(request.form.get("digest_hour") or 8)))
            except ValueError:
                pass
            try:
                vault["settings"]["alert_cooldown_sec"] = max(
                    0, int(request.form.get("cooldown") or 900))
            except ValueError:
                pass
            notice = "Global settings saved."
        elif action == "service":
            name = (request.form.get("svc_name") or "").strip()
            if name:
                vault["apps"][name] = {
                    "url": (request.form.get("svc_url") or "").strip(),
                    "type": request.form.get("svc_type", "web"),
                    "enabled": "svc_enabled" in request.form,
                    "restart_cmd": (request.form.get("svc_restart") or "").strip(),
                    "stop_cmd": (request.form.get("svc_stop") or "").strip(),
                    "start_cmd": (request.form.get("svc_start") or "").strip(),
                    "api_key": (request.form.get("svc_api_key") or "").strip(),
                }
                vault["metrics"].setdefault(name, {
                    "uptime": 0, "downtime": 0, "status": "Offline Data",
                    "log": "Awaiting execution loop...", "latency_ms": None,
                    "last_change": None, "consecutive_failures": 0,
                    "last_heal": None, "extra": {}, "strip": []})
                notice = f"Service '{name}' saved."
        elif action == "service_delete":
            name = request.form.get("svc_name", "")
            vault["apps"].pop(name, None)
            vault["metrics"].pop(name, None)
            notice = f"Service '{name}' removed."
        elif action == "user":
            username = (request.form.get("new_username") or "").strip()
            password = request.form.get("new_password") or ""
            err = auth.password_policy_error(password)
            if username and err is None:
                vault["users"][username] = {
                    "password": auth.hash_password(password),
                    "role": request.form.get("new_role", "User"), "pfp": ""}
                notice = f"User '{username}' saved."
            else:
                notice = err or "A username is required."
        elif action == "user_delete":
            username = request.form.get("username", "")
            if username != session.get("user"):
                vault["users"].pop(username, None)
                notice = f"User '{username}' removed."
            else:
                notice = "You cannot delete the account you are signed in with."
        elif action == "password":
            record = vault["users"].get(session["user"])
            ok, _ = auth.verify_password(record["password"],
                                         request.form.get("current_password") or "")
            new_pw = request.form.get("new_password") or ""
            err = auth.password_policy_error(new_pw)
            if ok and err is None:
                record["password"] = auth.hash_password(new_pw)
                notice = "Your password has been changed."
            else:
                notice = err or "Current password did not match."
        elif action == "import":
            f = request.files.get("import_file")
            try:
                data = json.load(f) if f else {}
                if isinstance(data.get("apps"), dict):
                    vault["apps"] = data["apps"]
                    for name in vault["apps"]:
                        vault["metrics"].setdefault(name, {
                            "uptime": 0, "downtime": 0, "status": "Offline Data",
                            "log": "Imported. Awaiting execution loop...", "latency_ms": None,
                            "last_change": None, "consecutive_failures": 0,
                            "last_heal": None, "extra": {}, "strip": []})
                    for name in list(vault["metrics"]):
                        if name not in vault["apps"]:
                            del vault["metrics"][name]
                if isinstance(data.get("settings"), dict):
                    vault["settings"].update(data["settings"])
                if "global_check_interval" in data:
                    vault["global_check_interval"] = data["global_check_interval"]
                notice = "Configuration imported."
            except Exception as e:
                notice = f"Import failed: {e}"
        elif action == "test_webhook":
            sent = send_discord(
                vault["settings"].get("webhook_url", ""),
                "🗼 Media Watchtower test alert",
                "If you can read this, Discord webhook alerting is wired up.", 3447003)
            notice = ("Test alert sent to Discord." if sent
                      else "Test alert failed. Check the webhook URL.")
        add_event(vault, "settings", f"Settings updated by {session['user']}: {action}.")
        save_local_vault(vault)
    return render_template("settings.html", config=vault, view="prefs",
                           notice=notice, version=APP_VERSION)


@web_app.route("/test-trigger")
@admin_required
def test_trigger():
    run_infrastructure_poll()
    return redirect(url_for("dashboard"))


@web_app.route("/settings/export")
@admin_required
def settings_export():
    vault = load_local_vault()
    payload = {
        "watchtower_config_version": APP_VERSION,
        "global_check_interval": vault.get("global_check_interval", 30),
        "custom_logo_url": vault.get("custom_logo_url", ""),
        "apps": vault.get("apps", {}),
        "settings": vault.get("settings", {}),
    }
    return Response(json.dumps(payload, indent=2), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=watchtower-config.json"})


# ---------------------------------------------------------------------- API

@web_app.route("/api/health")
def api_health():
    return jsonify({"ok": True, "version": APP_VERSION})


@web_app.route("/api/metrics")
@login_required
def api_metrics():
    vault = load_local_vault()
    return jsonify({
        "version": APP_VERSION,
        "summary": vault.get("summary") or summary_status(vault),
        "host": vault.get("host", {}),
        "services": {
            name: {
                "status": m["status"], "log": m["log"],
                "latency_ms": m.get("latency_ms"),
                "uptime_sec": m["uptime"], "downtime_sec": m["downtime"],
                "uptime_pct": (round(100 * m["uptime"] / (m["uptime"] + m["downtime"]), 1)
                               if (m["uptime"] + m["downtime"]) else None),
                "extra": m.get("extra", {}), "strip": m.get("strip", []),
                "trusted": vault["apps"].get(name, {}).get("type", "") in TRUSTED_TYPES,
                "controllable": service_controllable(vault["apps"].get(name, {})),
                "url": vault["apps"].get(name, {}).get("url", ""),
                "type": vault["apps"].get(name, {}).get("type", ""),
            } for name, m in vault["metrics"].items()
        },
    })


@web_app.route("/api/history")
@login_required
def api_history():
    vault = load_local_vault()
    return jsonify({"host_history": vault.get("host_history", [])})


@web_app.route("/api/events")
@login_required
def api_events():
    vault = load_local_vault()
    return jsonify({"events": vault.get("events", [])})


# ------------------------------------------------- control, diagnose, update

@web_app.route("/api/service/<name>/control", methods=["POST"])
@admin_required
def api_service_control(name):
    action = (request.get_json(silent=True) or {}).get("action", "")
    if action not in ("stop", "start", "restart"):
        return jsonify({"ok": False, "message": "Unknown action."}), 400
    vault = load_local_vault()
    ok, message = control_service(vault, name, action)
    return jsonify({"ok": ok, "message": message})


@web_app.route("/api/diagnose/<name>")
@login_required
def api_diagnose(name):
    vault = load_local_vault()
    return jsonify(diagnose_service(vault, name))


@web_app.route("/api/system")
@admin_required
def api_system():
    return jsonify({
        "version": APP_VERSION,
        "port": RUNTIME.get("port"),
        "process_uptime_sec": int(time.time() - RUNTIME["started"]),
    })


@web_app.route("/api/system/check-update", methods=["POST"])
@admin_required
def api_check_update():
    return jsonify(check_for_update())


@web_app.route("/api/system/update", methods=["POST"])
@admin_required
def api_apply_update():
    vault = load_local_vault()
    ok, message = apply_update(vault)
    return jsonify({"ok": ok, "message": message})


@web_app.route("/api/system/restart", methods=["POST"])
@admin_required
def api_restart():
    vault = load_local_vault()
    add_event(vault, "control", "Watchtower restarted from the web UI.")
    save_local_vault(vault)
    restart_watchtower(delay=1.0)
    return jsonify({"ok": True, "message": "Watchtower is restarting — refresh in about 10 seconds."})


@web_app.route("/api/system/stop", methods=["POST"])
@admin_required
def api_stop():
    vault = load_local_vault()
    stop_watchtower(vault)
    return jsonify({"ok": True, "message": "Watchtower is stopping. Start it again from the host terminal (./install.sh or python3 run.py)."})

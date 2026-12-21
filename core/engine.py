"""Media Watchtower telemetry engine.

Polls every configured service on an interval, samples host metrics with
psutil, keeps a rolling history for the dashboard charts, records an event
log, fires Discord webhook alerts on status transitions, and can attempt a
configured restart command when a service stays down (self-healing).

State lives in config.json next to this package (the "vault"). The format
is backward compatible with v0.1 configs; missing keys are filled in with
defaults on load.
"""

import json
import os
import subprocess
import sys
import threading
import time

import requests

try:
    import psutil
except ImportError:  # host metrics degrade gracefully without psutil
    psutil = None

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")

APP_VERSION = "0.2.0-alpha5"
HISTORY_CAP = 240          # samples kept per series (~2h at a 30s interval)
EVENT_CAP = 120
STRIP_CAP = 60             # checks shown in the per-service uptime strip
HEAL_AFTER_FAILURES = 3    # consecutive failures before a restart attempt
HEAL_COOLDOWN_SEC = 600

_lock = threading.Lock()
_net_last = {"t": None, "sent": 0, "recv": 0}

# Service types with a dedicated, maintained integration in Watchtower.
# Their dashboard cards carry the "Trusted by Media Watchtower" badge.
TRUSTED_TYPES = {"jellyfin", "threadfin", "pihole", "cluck"}

DEFAULT_APPS = {
    "Jellyfin": {"url": "http://127.0.0.1:8096", "type": "jellyfin", "enabled": True,
                 "restart_cmd": "", "stop_cmd": "", "start_cmd": "", "api_key": ""},
    "Threadfin": {"url": "http://127.0.0.1:34400", "type": "threadfin", "enabled": True,
                  "restart_cmd": "", "stop_cmd": "", "start_cmd": "", "api_key": ""},
    "Pihole": {"url": "http://127.0.0.1:80", "type": "pihole", "enabled": False,
               "restart_cmd": "", "stop_cmd": "", "start_cmd": "", "api_key": ""},
    "Cluck": {"url": "http://127.0.0.1:2500", "type": "cluck", "enabled": True,
              "restart_cmd": "", "stop_cmd": "", "start_cmd": "", "api_key": ""},
}


def _default_metrics():
    return {"uptime": 0, "downtime": 0, "status": "Offline Data",
            "log": "Awaiting execution loop...", "latency_ms": None,
            "last_change": None, "consecutive_failures": 0, "last_heal": None,
            "extra": {}, "strip": []}


def default_vault():
    return {
        "is_installed": False,
        "custom_logo_url": "",
        "global_check_interval": 30,
        "version": APP_VERSION,
        "users": {},
        "apps": {name: dict(cfg) for name, cfg in DEFAULT_APPS.items()},
        "metrics": {name: _default_metrics() for name in DEFAULT_APPS},
        "settings": {"webhook_url": "", "alert_cooldown_sec": 900, "self_heal": False,
                     "digest_enabled": False, "digest_hour": 8},
        "events": [],
        "host": {},
        "host_history": [],
    }


def load_local_vault():
    if not os.path.exists(CONFIG_FILE):
        vault = default_vault()
        save_local_vault(vault)
        return vault
    with open(CONFIG_FILE, "r") as f:
        vault = json.load(f)
    # Fill in anything a v0.1-era config does not have yet.
    fresh = default_vault()
    for key, value in fresh.items():
        if key not in vault:
            vault[key] = value
    for name, cfg in vault.get("apps", {}).items():
        for k, v in {"restart_cmd": "", "stop_cmd": "", "start_cmd": "",
                     "api_key": ""}.items():
            cfg.setdefault(k, v)
        m = vault["metrics"].setdefault(name, _default_metrics())
        for k, v in _default_metrics().items():
            m.setdefault(k, v)
    for name in list(vault["metrics"]):
        if name not in vault["apps"]:
            vault["metrics"][name].setdefault("extra", {})
    return vault


def save_local_vault(data):
    tmp = CONFIG_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=4)
    os.replace(tmp, CONFIG_FILE)


def add_event(vault, kind, message):
    vault.setdefault("events", []).insert(
        0, {"ts": int(time.time()), "kind": kind, "message": message})
    del vault["events"][EVENT_CAP:]


# ---------------------------------------------------------------- host metrics

def host_metrics():
    """Snapshot of host health. Every field degrades to None without psutil."""
    out = {"cpu_pct": None, "cpu_per_core": [], "ram_pct": None, "ram_used": None,
           "ram_total": None, "swap_pct": None, "disks": [], "load": None,
           "uptime_sec": None, "net_up_bps": None, "net_down_bps": None,
           "cpu_temp": None, "top_processes": [], "docker_available": False,
           "docker_containers": []}
    if psutil is None:
        return out
    out["cpu_pct"] = psutil.cpu_percent(interval=None)
    out["cpu_per_core"] = psutil.cpu_percent(interval=None, percpu=True)
    vm = psutil.virtual_memory()
    out["ram_pct"], out["ram_used"], out["ram_total"] = vm.percent, vm.used, vm.total
    out["swap_pct"] = psutil.swap_memory().percent
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except (PermissionError, OSError):
            continue
        out["disks"].append({"mount": part.mountpoint, "pct": usage.percent,
                              "used": usage.used, "total": usage.total})
    try:
        out["load"] = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        pass
    out["uptime_sec"] = int(time.time() - psutil.boot_time())
    counters = psutil.net_io_counters()
    now = time.time()
    if _net_last["t"] is not None and now > _net_last["t"]:
        dt = now - _net_last["t"]
        out["net_up_bps"] = int((counters.bytes_sent - _net_last["sent"]) / dt)
        out["net_down_bps"] = int((counters.bytes_recv - _net_last["recv"]) / dt)
    _net_last.update({"t": now, "sent": counters.bytes_sent, "recv": counters.bytes_recv})
    try:
        temps = psutil.sensors_temperatures()
        for entries in temps.values():
            if entries:
                out["cpu_temp"] = entries[0].current
                break
    except Exception:
        pass
    procs = []
    for p in psutil.process_iter(["name", "cpu_percent", "memory_percent"]):
        try:
            procs.append({"name": p.info["name"] or "?",
                          "cpu": round(p.info["cpu_percent"] or 0.0, 1),
                          "ram": round(p.info["memory_percent"] or 0.0, 1)})
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    procs.sort(key=lambda x: x["cpu"], reverse=True)
    out["top_processes"] = procs[:6]
    available, containers = docker_containers()
    out["docker_available"] = available
    out["docker_containers"] = containers
    return out


# ------------------------------------------------------------- service checks

def _timed_get(url, timeout=3, **kw):
    start = time.time()
    r = requests.get(url, timeout=timeout, **kw)
    return r, int((time.time() - start) * 1000)



def _check_cluck(target):
    """Cluck is a web app: healthy when its UI answers with HTTP 200."""
    r, ms = _timed_get(target)
    if r.status_code != 200:
        raise ValueError(f"Cluck UI returned HTTP {r.status_code}")
    extra = {}
    if "cluck" in (r.text or "").lower() or "xitter" in (r.text or "").lower():
        extra["app"] = "Cluck"
    return "Healthy", "Cluck is up and serving its web app.", ms, extra


def _check_tcp(target):
    """TCP connect check. The URL field holds host:port (scheme optional)."""
    import socket
    from urllib.parse import urlparse
    raw = target if "//" in target else "//" + target
    parsed = urlparse(raw)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    start = time.time()
    with socket.create_connection((host, port), timeout=3):
        pass
    ms = int((time.time() - start) * 1000)
    return "Healthy", f"TCP port {host}:{port} accepts connections.", ms, {"port": port}


def _check_systemd(unit):
    """systemd unit check. The URL field holds the unit name."""
    unit = unit.strip()
    try:
        proc = subprocess.run(["systemctl", "is-active", unit],
                              capture_output=True, text=True, timeout=5)
    except FileNotFoundError:
        raise ValueError("systemctl is not available on this host")
    state = (proc.stdout or "").strip()
    if state == "active":
        return "Healthy", f"systemd unit {unit} is active.", None, {"state": state}
    return "Unhealthy", f"systemd unit {unit} is '{state or 'unknown'}'.", None, {"state": state}


def _check_docker(container):
    """Docker container check. The URL field holds the container name."""
    container = container.strip()
    try:
        proc = subprocess.run(["docker", "inspect", "-f", "{{.State.Status}}", container],
                              capture_output=True, text=True, timeout=5)
    except FileNotFoundError:
        raise ValueError("docker is not available on this host")
    if proc.returncode != 0:
        raise ValueError(f"container '{container}' not found")
    state = (proc.stdout or "").strip()
    if state == "running":
        return "Healthy", f"container {container} is running.", None, {"state": state}
    return "Unhealthy", f"container {container} is '{state}'.", None, {"state": state}


def docker_containers():
    """(available, [{name, image, status}]) from the local docker CLI."""
    try:
        proc = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}"],
            capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, Exception):
        return False, []
    if proc.returncode != 0:
        return False, []
    out = []
    for line in (proc.stdout or "").strip().splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            out.append({"name": parts[0], "image": parts[1], "status": parts[2]})
    return True, out


def check_service(name, cfg):
    """Return (status, log, latency_ms, extra) for one service."""
    target = cfg["url"].rstrip("/")
    kind = cfg.get("type", "web")
    extra = {}
    try:
        if kind == "jellyfin":
            r, ms = _timed_get(f"{target}/health")
            if r.status_code != 200:
                raise ValueError(f"Health endpoint returned HTTP {r.status_code}")
            try:
                info, _ = _timed_get(f"{target}/System/Info/Public")
                if info.status_code == 200:
                    j = info.json()
                    extra["version"] = j.get("Version", "")
                    extra["server_name"] = j.get("ServerName", "")
            except Exception:
                pass
            if cfg.get("api_key"):
                try:
                    s, _ = _timed_get(f"{target}/Sessions",
                                      headers={"X-Emby-Token": cfg["api_key"]})
                    if s.status_code == 200:
                        extra["active_sessions"] = len(s.json())
                except Exception:
                    pass
            return "Healthy", "Jellyfin health endpoint responding.", ms, extra
        if kind == "threadfin":
            r, ms = _timed_get(target)
            if r.status_code != 200:
                raise ValueError(f"UI returned HTTP {r.status_code}")
            return "Healthy", "Threadfin interface reachable.", ms, extra
        if kind == "pihole":
            r, ms = _timed_get(f"{target}/admin/api.php?summaryRaw")
            if r.status_code != 200:
                raise ValueError(f"API returned HTTP {r.status_code}")
            j = r.json()
            extra["queries_today"] = j.get("dns_queries_today")
            extra["blocked_today"] = j.get("ads_blocked_today")
            extra["blocked_pct"] = j.get("ads_percentage_today")
            extra["blocklist_domains"] = j.get("domains_being_blocked")
            if j.get("status") == "disabled":
                return "Degraded", "Pi-hole is up but blocking is turned off.", ms, extra
            return "Healthy", "Pi-hole API responding, blocking active.", ms, extra
        if kind == "cluck":
            return _check_cluck(target)
        if kind == "tcp":
            return _check_tcp(target)
        if kind == "systemd":
            return _check_systemd(target)
        if kind == "docker":
            return _check_docker(target)
        # generic web endpoint
        r, ms = _timed_get(target)
        if r.status_code >= 400:
            raise ValueError(f"Endpoint returned HTTP {r.status_code}")
        return "Healthy", f"Endpoint responding (HTTP {r.status_code}).", ms, extra
    except Exception as e:
        return "Unhealthy", f"Diagnostic exception: {e}", None, extra


# ------------------------------------------------------------------- alerting

def send_discord(webhook_url, title, description, color):
    if not webhook_url:
        return False
    try:
        r = requests.post(webhook_url, json={
            "username": "Media Watchtower",
            "embeds": [{"title": title, "description": description,
                        "color": color, "timestamp": time.strftime(
                            "%Y-%m-%dT%H:%M:%SZ", time.gmtime())}],
        }, timeout=5)
        return r.status_code in (200, 204)
    except Exception:
        return False


def _maybe_heal(vault, name, cfg, metric):
    """Attempt the configured restart command for a service that stays down."""
    if not vault.get("settings", {}).get("self_heal"):
        return
    cmd = (cfg.get("restart_cmd") or "").strip()
    if not cmd:
        return
    if metric["consecutive_failures"] < HEAL_AFTER_FAILURES:
        return
    last = metric.get("last_heal") or 0
    if time.time() - last < HEAL_COOLDOWN_SEC:
        return
    metric["last_heal"] = int(time.time())
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
        ok = proc.returncode == 0
        detail = (proc.stdout or proc.stderr or "").strip()[:200]
    except Exception as e:
        ok, detail = False, str(e)[:200]
    msg = (f"Self-heal {'succeeded' if ok else 'failed'} for {name}: `{cmd}`"
           + (f" — {detail}" if detail else ""))
    add_event(vault, "heal", msg)
    send_discord(vault["settings"].get("webhook_url", ""),
                 f"{'🛠️' if ok else '⚠️'} Self-heal {'attempted' if ok else 'failed'}: {name}",
                 msg + "\nIf the service is still down, run `journalctl -u <service> -n 50` "
                       "on the host to inspect its logs.", 3066993 if ok else 15105570)


# ---------------------------------------------------------------------- poll

def summary_status(vault):
    """Plain-English one-line health summary for the dashboard banner."""
    metrics = vault.get("metrics", {})
    total = len([m for m in metrics.values() if m["status"] != "Disabled"])
    healthy = len([m for m in metrics.values() if m["status"] == "Healthy"])
    degraded = [n for n, m in metrics.items() if m["status"] == "Degraded"]
    down = [n for n, m in metrics.items() if m["status"] == "Unhealthy"]
    host = vault.get("host", {})
    bits = []
    if down:
        bits.append(f"{', '.join(down)} {'is' if len(down) == 1 else 'are'} DOWN")
    if degraded:
        bits.append(f"{', '.join(degraded)} degraded")
    if not down and not degraded:
        bits.append(f"All {total} monitored services are healthy")
    elif healthy:
        bits.append(f"{healthy} of {total} services healthy")
    if host.get("cpu_pct") is not None:
        bits.append(f"host CPU {host['cpu_pct']:.0f}%, RAM {host['ram_pct']:.0f}%")
    return ". ".join(bits) + "."



def maybe_send_digest(vault):
    """Once a day at the configured hour, post a summary to Discord."""
    settings = vault.get("settings", {})
    if not settings.get("digest_enabled"):
        return
    webhook = settings.get("webhook_url", "")
    if not webhook:
        return
    now = time.localtime()
    if now.tm_hour != int(settings.get("digest_hour", 8)):
        return
    today = time.strftime("%Y-%m-%d", now)
    if vault.get("last_digest") == today:
        return
    vault["last_digest"] = today
    lines = [vault.get("summary") or summary_status(vault), ""]
    for name, m in vault.get("metrics", {}).items():
        icon = {"Healthy": "🟢", "Degraded": "🟡", "Unhealthy": "🔴"}.get(m["status"], "⚪")
        pct = ""
        total = m["uptime"] + m["downtime"]
        if total:
            pct = f" ({100 * m['uptime'] / total:.0f}% uptime)"
        lines.append(f"{icon} **{name}** — {m['status']}{pct}")
    host = vault.get("host", {})
    if host.get("cpu_pct") is not None:
        lines.append(f"\nHost: CPU {host['cpu_pct']:.0f}%, RAM {host['ram_pct']:.0f}%")
    if send_discord(webhook, "🗼 Media Watchtower daily digest", "\n".join(lines), 3447003):
        add_event(vault, "digest", "Daily digest sent to Discord.")


def run_infrastructure_poll():
    with _lock:
        vault = load_local_vault()
        if not vault.get("is_installed"):
            return vault
        tick = vault.get("global_check_interval", 30)
        settings = vault.get("settings", {})
        webhook = settings.get("webhook_url", "")
        cooldown = settings.get("alert_cooldown_sec", 900)

        vault["host"] = host_metrics()
        vault["host_history"].append({
            "t": int(time.time()), "cpu": vault["host"]["cpu_pct"],
            "ram": vault["host"]["ram_pct"], "net_up": vault["host"]["net_up_bps"],
            "net_down": vault["host"]["net_down_bps"]})
        del vault["host_history"][:-HISTORY_CAP]

        for name, cfg in list(vault["apps"].items()):
            metric = vault["metrics"].setdefault(name, _default_metrics())
            if not cfg.get("enabled", True):
                metric["status"] = "Disabled"
                metric["log"] = "Monitoring loop inactive."
                continue
            previous = metric["status"]
            status, log, latency, extra = check_service(name, cfg)
            metric["status"], metric["log"] = status, log
            metric["latency_ms"], metric["extra"] = latency, extra
            metric["strip"] = (metric.get("strip", []) + [status == "Healthy"])[-STRIP_CAP:]
            if status == "Healthy":
                metric["uptime"] += tick
                metric["consecutive_failures"] = 0
            else:
                metric["downtime"] += tick
                metric["consecutive_failures"] = metric.get("consecutive_failures", 0) + 1
            if status != previous and previous != "Offline Data":
                metric["last_change"] = int(time.time())
                add_event(vault, "status", f"{name}: {previous} → {status}. {log}")
                last_alert = metric.get("last_alert") or 0
                if time.time() - last_alert >= cooldown:
                    metric["last_alert"] = int(time.time())
                    if status == "Unhealthy":
                        send_discord(webhook, f"🔴 {name} is DOWN", log, 15158332)
                    elif status == "Degraded":
                        send_discord(webhook, f"🟡 {name} is degraded", log, 15105570)
                    elif status == "Healthy" and previous in ("Unhealthy", "Degraded"):
                        send_discord(webhook, f"🟢 {name} recovered",
                                     "The service is responding normally again.", 3066993)
            if status == "Unhealthy":
                _maybe_heal(vault, name, cfg, metric)

        vault["summary"] = summary_status(vault)
        maybe_send_digest(vault)
        save_local_vault(vault)
        return vault


def start_telemetry_loop():
    psutil and psutil.cpu_percent(interval=None)  # prime the CPU sampler
    while True:
        try:
            vault = run_infrastructure_poll()
            interval = (vault or {}).get("global_check_interval", 30)
        except Exception:
            interval = 30
        time.sleep(max(5, interval))


# ------------------------------------------- service control and diagnostics

RUNTIME = {"started": time.time(), "port": None}
GITHUB_REPO = "autocorrectdev/media_watchtower"


def _run(cmd, shell=False, timeout=20):
    """Run a command, return (ok, combined output trimmed to ~600 chars)."""
    try:
        proc = subprocess.run(cmd, shell=shell, capture_output=True, text=True,
                              timeout=timeout)
        out = ((proc.stdout or "") + (proc.stderr or "")).strip()
        return proc.returncode == 0, out[:600]
    except subprocess.TimeoutExpired:
        return False, f"command timed out after {timeout}s"
    except Exception as exc:
        return False, str(exc)[:300]


def control_plan(cfg, action):
    """Resolve a stop/start/restart request to (argv-or-shell-string, shell?)
    or (None, reason). Explicit per-service commands win; systemd and docker
    services derive theirs from the unit / container in the URL field."""
    kind = cfg.get("type", "web")
    target = (cfg.get("url") or "").strip()
    custom = (cfg.get(f"{action}_cmd") or "").strip()
    if custom:
        return custom, True
    if action == "restart" and (cfg.get("restart_cmd") or "").strip():
        return cfg["restart_cmd"].strip(), True
    if kind == "systemd" and target:
        return ["systemctl", action, target], False
    if kind == "docker" and target:
        return ["docker", action, target], False
    return None, (f"No {action} command is configured for this service. "
                  "Add one in Settings, or use a systemd/docker service type "
                  "so Watchtower can derive it.")


def service_controllable(cfg):
    return {action: control_plan(cfg, action)[0] is not None
            for action in ("stop", "start", "restart")}


def control_service(vault, name, action):
    cfg = vault["apps"].get(name)
    if cfg is None:
        return False, f"Unknown service '{name}'."
    cmd, shell = control_plan(cfg, action)
    if cmd is None:
        return False, shell
    ok, out = _run(cmd, shell=shell, timeout=30)
    shown = cmd if isinstance(cmd, str) else " ".join(cmd)
    msg = f"{action.capitalize()} {'succeeded' if ok else 'FAILED'} for {name}: `{shown}`"
    if out:
        msg += f" — {out}"
    if not ok and shell:
        msg += (" (If the command kills processes by name, it may also have "
                "caught the shell that launched it — the next poll shows the "
                "service's real state.)")
    add_event(vault, "control", msg)
    save_local_vault(vault)
    return ok, msg


def _parse_target(cfg):
    from urllib.parse import urlparse
    raw = (cfg.get("url") or "").strip()
    parsed = urlparse(raw if "//" in raw else "//" + raw)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return parsed.scheme or "http", host, port


def diagnose_service(vault, name):
    """A structured 'why is it down' report for one service."""
    import socket
    cfg = vault["apps"].get(name)
    if cfg is None:
        return {"ok": False, "error": f"Unknown service '{name}'."}
    metric = vault["metrics"].get(name, _default_metrics())
    kind = cfg.get("type", "web")
    sections = []

    def section(title, state, lines):
        sections.append({"title": title, "state": state, "lines": lines})

    total = metric["uptime"] + metric["downtime"]
    pct = f"{100 * metric['uptime'] / total:.1f}%" if total else "n/a"
    changed = metric.get("last_change")
    section("What Watchtower sees", "info", [
        f"Status: {metric['status']} — {metric['log']}",
        f"Uptime so far: {pct} · consecutive failures: {metric.get('consecutive_failures', 0)}",
        ("Last status change: " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(changed))) if changed else "No status change recorded yet.",
    ])

    facts = {"tcp_ok": None, "listener": None, "http_ok": None}
    if kind in ("systemd", "docker"):
        target = (cfg.get("url") or "").strip()
        if kind == "systemd":
            ok, out = _run(["systemctl", "show", target, "-p",
                            "ActiveState,SubState,ExecMainStatus,ActiveEnterTimestamp"],
                           timeout=8)
            section("systemd unit state", "ok" if ok else "fail",
                    out.splitlines() if out else ["(no output)"])
            ok2, logs = _run(["journalctl", "-u", target, "-n", "15", "--no-pager"],
                             timeout=8)
            section("Recent journal entries", "info" if ok2 else "warn",
                    logs.splitlines()[-15:] if logs else
                    ["(no journal output — reading the journal may need more permission)"])
        else:
            ok, out = _run(["docker", "inspect", "-f",
                            "status={{.State.Status}} exit={{.State.ExitCode}} started={{.State.StartedAt}}",
                            target], timeout=8)
            section("Container state", "ok" if ok else "fail",
                    out.splitlines() if out else ["(no output)"])
            ok2, logs = _run(["docker", "logs", "--tail", "25", target], timeout=8)
            section("Recent container logs", "info" if ok2 else "warn",
                    logs.splitlines()[-25:] if logs else ["(no log output)"])
    else:
        scheme, host, port = _parse_target(cfg)
        try:
            infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
            ips = sorted({i[4][0] for i in infos})
            section("Name resolution", "ok", [f"{host} resolves to {', '.join(ips)}"])
        except Exception as exc:
            section("Name resolution", "fail", [f"{host} does not resolve: {exc}"])
        start = time.time()
        try:
            with socket.create_connection((host, port), timeout=4):
                pass
            facts["tcp_ok"] = True
            section("TCP connection", "ok",
                    [f"{host}:{port} accepted a connection in {int((time.time() - start) * 1000)} ms."])
        except Exception as exc:
            facts["tcp_ok"] = False
            section("TCP connection", "fail", [f"{host}:{port} refused or timed out: {exc}"])
        if host in ("127.0.0.1", "localhost", "::1") and psutil is not None:
            owner = None
            try:
                for conn in psutil.net_connections(kind="tcp"):
                    if conn.laddr and conn.laddr.port == port and conn.status == psutil.CONN_LISTEN:
                        owner = conn.pid
                        break
            except Exception:
                owner = None
            facts["listener"] = owner
            if owner:
                try:
                    proc = psutil.Process(owner)
                    section("Local listener", "ok",
                            [f"Port {port} is held by PID {owner} ({proc.name()}):",
                             " ".join(proc.cmdline())[:300]])
                except Exception:
                    section("Local listener", "ok", [f"Port {port} is held by PID {owner}."])
            else:
                section("Local listener", "fail",
                        [f"Nothing on this host is listening on port {port}. "
                         "The app itself is not running, or it is bound to a different port."])
        if kind != "tcp":
            try:
                r, ms = _timed_get(cfg["url"].rstrip("/"), timeout=5)
                facts["http_ok"] = r.status_code < 500
                lines = [f"HTTP {r.status_code} in {ms} ms",
                         f"Server header: {r.headers.get('Server', '(none)')}"]
                if scheme == "https":
                    lines.append("TLS handshake succeeded (certificate details not shown).")
                section("HTTP probe", "ok" if r.status_code < 400 else "warn", lines)
            except Exception as exc:
                facts["http_ok"] = False
                section("HTTP probe", "fail", [f"Request failed: {exc}"])

    events = [e for e in vault.get("events", []) if name in e.get("message", "")][:5]
    if events:
        section("Recent Watchtower events", "info",
                [time.strftime("%H:%M:%S", time.localtime(e["ts"])) + " — " + e["message"]
                 for e in events])

    if kind in ("systemd", "docker"):
        verdict = ("Watchtower can see the manager state above; the most useful "
                   "next step is the log tail — the last lines usually name the failure.")
    elif facts["tcp_ok"] is False and facts["listener"] is None and _parse_target(cfg)[1] in ("127.0.0.1", "localhost"):
        verdict = ("Nothing is listening on the port: the app itself is down. "
                   "Start it from its card, or check its own logs for why it exited.")
    elif facts["tcp_ok"] is False:
        verdict = ("The port does not answer: the app is down, the host is "
                   "unreachable, or a firewall is dropping the connection.")
    elif facts["http_ok"] is False:
        verdict = ("The port answers but the app errors at the HTTP level — "
                   "it is up but unhappy; its own logs are the next stop.")
    elif metric["status"] == "Healthy":
        verdict = "Every probe passes right now — the service looks healthy from here."
    else:
        verdict = "Probes are mixed; the sections above show exactly which layer disagrees."
    return {"ok": True, "service": name, "type": kind, "verdict": verdict,
            "sections": sections}


# ------------------------------------------------------------- self-update

def _version_key(v):
    import re
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)(\d+))?$", (v or "").strip().lstrip("v"))
    if not m:
        return (0, 0, 0, 0, 0)
    stage = {"alpha": 1, "beta": 2, "rc": 3}.get(m.group(4), 4)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), stage,
            int(m.group(5) or 0))


def _git(*args, timeout=30):
    return _run(["git", "-C", BASE_DIR] + list(args), timeout=timeout)


def is_git_install():
    return os.path.isdir(os.path.join(BASE_DIR, ".git"))


def current_branch():
    ok, out = _git("rev-parse", "--abbrev-ref", "HEAD", timeout=8)
    return out.strip() if ok and out.strip() else None


def check_for_update():
    """Compare this install against the newest GitHub release and, for git
    installs, against the tracked branch on origin."""
    result = {"current": APP_VERSION, "is_git_install": is_git_install(),
              "branch": current_branch(), "latest_release": None,
              "behind": 0, "update_available": False, "notes": ""}
    try:
        r = requests.get(
            f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=5",
            timeout=8, headers={"Accept": "application/vnd.github+json"})
        if r.status_code == 200:
            for rel in r.json():
                if not rel.get("draft"):
                    result["latest_release"] = rel["tag_name"].lstrip("v")
                    break
    except Exception:
        result["notes"] = "Could not reach GitHub to check releases."
    if result["latest_release"] and _version_key(result["latest_release"]) > _version_key(APP_VERSION):
        result["update_available"] = True
        result["notes"] = f"Release {result['latest_release']} is newer than {APP_VERSION}."
    if result["is_git_install"] and result["branch"]:
        _git("fetch", "origin", timeout=30)
        ok, out = _git("rev-list", "--count", f"HEAD..origin/{result['branch']}", timeout=8)
        if ok:
            try:
                result["behind"] = int(out.strip())
            except ValueError:
                pass
        if result["behind"] > 0:
            result["update_available"] = True
            result["notes"] = (result["notes"] + " " if result["notes"] else "") +                 f"{result['behind']} newer commit(s) on origin/{result['branch']}."
    if not result["update_available"] and not result["notes"]:
        result["notes"] = "You are on the newest code Watchtower can see."
    return result


def apply_update(vault):
    """Pull the tracked branch (installer semantics: tracked files reset,
    config.json and .venv are untracked and preserved), refresh Python
    dependencies, then restart into the new code."""
    if not is_git_install():
        return False, ("This install was packaged (no .git directory), so it "
                       "cannot self-update. Download the newest .deb from the "
                       "project releases page and install it over the top — "
                       "your config.json is kept.")
    branch = current_branch()
    if not branch:
        return False, "Could not determine the current branch."
    ok, out = _git("fetch", "origin", timeout=60)
    if not ok:
        return False, f"git fetch failed: {out}"
    ok, out = _git("reset", "--hard", f"origin/{branch}", timeout=30)
    if not ok:
        return False, f"git reset failed: {out}"
    req = os.path.join(BASE_DIR, "requirements.txt")
    if os.path.exists(req):
        ok2, out2 = _run([sys.executable, "-m", "pip", "install", "-q", "-r", req],
                         timeout=300)
        if not ok2:
            add_event(vault, "update", f"Code updated to origin/{branch} but dependency install failed: {out2[:200]}")
            save_local_vault(vault)
            return False, f"Code updated, but installing dependencies failed: {out2[:300]}"
    add_event(vault, "update", f"Watchtower updated itself to origin/{branch} from the web UI and is restarting.")
    save_local_vault(vault)
    restart_watchtower(delay=1.5)
    return True, f"Updated to origin/{branch}. Watchtower is restarting — refresh in about 10 seconds."


def restart_watchtower(delay=1.0):
    """Relaunch the daemon on the same port after this process exits.
    A detached helper does the waiting, killing and relaunching."""
    port = RUNTIME.get("port") or 8228
    log = os.path.join(BASE_DIR, "watchtower_runtime.log")
    script = (
        f"sleep {delay}; kill {os.getpid()} 2>/dev/null; "
        f"for i in $(seq 1 30); do "
        f"cd {BASE_DIR} && nohup {sys.executable} run.py --daemon {port} >> {log} 2>&1 & "
        f"sleep 2; kill -0 $! 2>/dev/null && break; done"
    )
    subprocess.Popen(["bash", "-c", script], start_new_session=True,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def stop_watchtower(vault, delay=0.8):
    add_event(vault, "control", "Watchtower stopped from the web UI.")
    save_local_vault(vault)
    threading.Timer(delay, os._exit, args=(0,)).start()

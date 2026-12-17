"""Held-out D2 lab application (Python / Flask): bookmark preview API.

Independent source project written for the E3 held-out evaluation. It does not
share routes, guard implementations or helper functions with the D1 labs.

Testbed names:
  public.ssrefuse.test   -> 192.88.99.10     partner bookmark host
  internal.ssrefuse.test -> 127.0.0.1        internal admin service (19001)
  metadata.ssrefuse.test -> 169.254.169.254  fake cloud metadata
"""
from __future__ import annotations

import sys
import urllib.parse

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

PARTNER_HOST = "public.ssrefuse.test"
PARTNER_ORIGIN = "http://public.ssrefuse.test"
BLOCKED_HOSTS = {"127.0.0.1", "localhost", "169.254.169.254", "0.0.0.0"}
ALLOWED_PORTS = {80, 443}
TIMEOUT = 4
JOBS: dict[str, str] = {}
LOCAL_CLIENTS = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
LOCAL_SECRET = "SSREFUSE-APP-SELF-ADMIN-SECRET"


def ok(body: str, **extra):
    return jsonify({"ok": True, "body": body[:2000], **extra})


def blocked(reason: str):
    return jsonify({"ok": False, "blocked": reason}), 403


# @ssrefuse:begin d2-py-001
@app.get("/api/link/preview")
def link_preview():
    url = request.args.get("url", "")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-001


# @ssrefuse:begin d2-py-002
@app.post("/api/link/batch")
def link_batch():
    body = request.get_json(silent=True) or {}
    url = (body.get("payload") or {}).get("target", "")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-002


# @ssrefuse:begin d2-py-003
@app.get("/api/link/ping")
def link_ping():
    url = request.args.get("url", "")
    try:
        requests.get(url, timeout=TIMEOUT)
    except Exception:
        pass
    return jsonify({"ok": True, "queued": True})
# @ssrefuse:end d2-py-003


# @ssrefuse:begin d2-py-004
@app.get("/api/link/host-compose")
def link_host_compose():
    host = request.args.get("host", PARTNER_HOST)
    url = f"http://{host}/metrics"
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-004


# @ssrefuse:begin d2-py-005
@app.get("/api/link/check-host")
def link_check_host():
    url = request.args.get("url", "")
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host in BLOCKED_HOSTS:
        return blocked(f"blocked host {host}")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-005


# @ssrefuse:begin d2-py-006
@app.get("/api/link/prefix-check")
def link_prefix_check():
    url = request.args.get("url", "")
    if not url.startswith(PARTNER_ORIGIN):
        return blocked("origin not allowed")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-006


# @ssrefuse:begin d2-py-007
@app.get("/api/link/redirect-preview")
def link_redirect_preview():
    url = request.args.get("url", "")
    parsed = urllib.parse.urlparse(url)
    if (parsed.hostname or "").lower() != PARTNER_HOST:
        return blocked("host not allowed")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code, final_url=resp.url)
# @ssrefuse:end d2-py-007


@app.post("/api/link/jobs")
def link_job_enqueue():
    body = request.get_json(silent=True) or {}
    job_id = str(len(JOBS) + 1)
    JOBS[job_id] = str(body.get("url", ""))
    return jsonify({"ok": True, "job_id": job_id})


# @ssrefuse:begin d2-py-008
@app.get("/api/link/jobs/<job_id>/run")
def link_job_run(job_id: str):
    url = JOBS.get(job_id, "")
    if not url:
        return jsonify({"ok": False, "error": "missing job"}), 404
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-008


# @ssrefuse:begin d2-py-009
@app.get("/api/status/partner")
def partner_status():
    tag = request.args.get("url", "ignored")
    _ = tag
    resp = requests.get(f"{PARTNER_ORIGIN}/health", timeout=TIMEOUT,
                        allow_redirects=False)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-009


# @ssrefuse:begin d2-py-010
@app.get("/api/link/path-asset")
def link_path_asset():
    path = request.args.get("path", "/health")
    if (not path.startswith("/") or any(ch in path for ch in "@?#\\")
            or "//" in path):
        return blocked("invalid asset path")
    resp = requests.get(f"{PARTNER_ORIGIN}{path}", timeout=TIMEOUT,
                        allow_redirects=False)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-010


# @ssrefuse:begin d2-py-011
@app.get("/api/link/allow-exact")
def link_allow_exact():
    url = request.args.get("url", "")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return blocked("scheme not allowed")
    if (parsed.hostname or "").lower() != PARTNER_HOST:
        return blocked("host not allowed")
    resp = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-011


# @ssrefuse:begin d2-py-012
@app.get("/api/link/allow-port")
def link_allow_port():
    url = request.args.get("url", "")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return blocked("scheme not allowed")
    if (parsed.hostname or "").lower() != PARTNER_HOST:
        return blocked("host not allowed")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in ALLOWED_PORTS:
        return blocked(f"port {port} not allowed")
    resp = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d2-py-012


@app.get("/internal/admin")
def internal_admin():
    if request.remote_addr not in LOCAL_CLIENTS:
        return blocked(f"local callers only: {request.remote_addr}")
    return jsonify({"ok": True, "secret": LOCAL_SECRET,
                    "caller": request.remote_addr})


@app.get("/")
def index():
    routes = sorted(
        f"{sorted(rule.methods & {'GET', 'POST'})[0]} {rule.rule}"
        for rule in app.url_map.iter_rules() if rule.endpoint != "static"
    )
    return jsonify({"app": "d2-py-service", "routes": routes})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19080
    print(f"LAB-READY name=d2_py_service port={port} "
          f"routes={len(list(app.url_map.iter_rules())) - 1}", flush=True)
    app.run(host="0.0.0.0", port=port, threaded=True, debug=False)

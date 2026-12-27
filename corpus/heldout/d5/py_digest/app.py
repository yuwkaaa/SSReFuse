"""D5 independent single-file lab (Python / Flask): digest fetcher.

New application and route shapes written for the post-review independent tier.
Guards are S0-S7 and are implemented here, not shared with D1/D2/D4.
"""
from __future__ import annotations

import sys
import urllib.parse

import requests
from flask import Flask, jsonify, request

app = Flask(__name__)
TIMEOUT = 4
PARTNER_HOST = "public.ssrefuse.test"
PARTNER_ORIGIN = "http://public.ssrefuse.test"
BLOCKED_HOSTS = {"127.0.0.1", "localhost", "169.254.169.254", "0.0.0.0"}
LOCAL_CLIENTS = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
LOCAL_SECRET = "SSREFUSE-APP-SELF-ADMIN-SECRET"
JOBS: dict[str, str] = {}


def ok(body: str, **extra):
    return jsonify({"ok": True, "body": body[:2000], **extra})


def blocked(reason: str):
    return jsonify({"ok": False, "blocked": reason}), 403


# @ssrefuse:begin d5-py-001
@app.get("/api/digest/preview")
def digest_preview():
    url = request.args.get("url", "")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-001


# @ssrefuse:begin d5-py-002
@app.get("/api/digest/partner")
def digest_partner():
    url = request.args.get("url", "")
    if not url.startswith(PARTNER_ORIGIN):
        return blocked("origin text mismatch")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-002


# @ssrefuse:begin d5-py-003
@app.get("/api/digest/port")
def digest_port():
    url = request.args.get("url", "")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return blocked("scheme not allowed")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in (80, 443):
        return blocked(f"port {port} not allowed")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-003


# @ssrefuse:begin d5-py-004
@app.get("/api/digest/decoded")
def digest_decoded():
    url = request.args.get("url", "")
    decoded = urllib.parse.unquote(url)
    host = (urllib.parse.urlparse(decoded).hostname or "").lower()
    if host in BLOCKED_HOSTS:
        return blocked("blocked host")
    resp = requests.get(url, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-004


@app.post("/api/digest/queue")
def digest_queue():
    body = request.get_json(silent=True) or {}
    job_id = str(len(JOBS) + 1)
    JOBS[job_id] = str(body.get("url", ""))
    return jsonify({"ok": True, "job_id": job_id})


# @ssrefuse:begin d5-py-005
@app.get("/api/digest/queue/<job_id>/run")
def digest_queue_run(job_id: str):
    target = JOBS.get(job_id, "")
    if not target:
        return jsonify({"ok": False, "error": "missing job"}), 404
    resp = requests.get(target, timeout=TIMEOUT)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-005


# @ssrefuse:begin d5-py-006
@app.get("/api/digest/allow")
def digest_allow():
    url = request.args.get("url", "")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return blocked("scheme not allowed")
    if (parsed.hostname or "").lower() != PARTNER_HOST:
        return blocked("host not allowed")
    resp = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-006


# @ssrefuse:begin d5-py-007
@app.get("/api/digest/item")
def digest_item():
    item_id = request.args.get("id", "")
    if not item_id.isdigit() or len(item_id) > 8:
        return blocked("numeric item id required")
    resp = requests.get(f"{PARTNER_ORIGIN}/item/{item_id}", timeout=TIMEOUT,
                        allow_redirects=False)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-007


# @ssrefuse:begin d5-py-008
@app.get("/api/digest/canonical")
def digest_canonical():
    url = request.args.get("url", "")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http" or parsed.netloc != PARTNER_HOST:
        return blocked("canonical origin mismatch")
    if parsed.username is not None or parsed.password is not None:
        return blocked("userinfo not allowed")
    if not parsed.path.startswith("/") or "\\" in url:
        return blocked("invalid path")
    resp = requests.get(url, timeout=TIMEOUT, allow_redirects=False)
    return ok(resp.text, status=resp.status_code)
# @ssrefuse:end d5-py-008


@app.get("/internal/admin")
def internal_admin():
    if request.remote_addr not in LOCAL_CLIENTS:
        return blocked(f"local callers only: {request.remote_addr}")
    return jsonify({"ok": True, "secret": LOCAL_SECRET,
                    "caller": request.remote_addr})


@app.get("/")
def index():
    return jsonify({"app": "d5-py-digest"})


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 19080
    print(f"LAB-READY name=d5_py_digest port={port} routes=8", flush=True)
    app.run(host="0.0.0.0", port=port, threaded=True, debug=False)

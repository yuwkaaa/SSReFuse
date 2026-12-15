"""WAF/request-filter extension lab. Unscored; see ground-truth.yaml.

argv: port public_port internal_port

The keyword route models an edge filter that scans the decoded value for
literal internal names. The source route models a guard that validates the
query binding while the sink reads the JSON binding.
"""
from __future__ import annotations

import re
import sys
from urllib.parse import urlparse

import requests
from flask import Flask, jsonify, request

PORT, PUBLIC_PORT, INTERNAL_PORT = map(int, sys.argv[1:4])
BLOCK = re.compile(r"127\.0\.0\.1|localhost|169\.254\.169\.254", re.IGNORECASE)

app = Flask(__name__)


def fetch(target: str):
    try:
        response = requests.get(target, timeout=5)
        return response.text, response.status_code
    except Exception as exc:  # noqa: BLE001 - the client failure is the evidence
        return f"sink_error: {type(exc).__name__}: {exc}", 502


@app.get("/preview/waf-keyword")
def waf_keyword():
    target = request.args.get("url", "")
    if BLOCK.search(target):
        return jsonify(error="keyword filter"), 403
    body, status = fetch(target)
    return body, status


@app.post("/preview/waf-source")
def waf_source():
    query_target = request.args.get("url", "")
    try:
        if urlparse(query_target).port != PUBLIC_PORT:
            return jsonify(error="query target is not the allowed port"), 403
    except ValueError:
        return jsonify(error="query target is invalid"), 403
    payload = request.get_json(silent=True) or {}
    target = str(payload.get("url") or query_target)
    body, status = fetch(target)
    return body, status


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=PORT, debug=False, use_reloader=False)

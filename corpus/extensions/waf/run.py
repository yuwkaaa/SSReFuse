#!/usr/bin/env python3
"""Run the unscored WAF/request-filter extension.

Four cases, each varying one guard or binding:

* node keyword filter + tab in the authority (G20);
* the same payload against Flask, where the client rejects the control char
  (a runtime control, not a bypass);
* Flask guard reads the query while the sink reads the JSON body (G21);
* Node guard reads the first duplicate query value while the router binds the
  last one (G21).

The runner starts two canaries on loopback: a public one on 127.0.0.2 and an
internal one on 127.0.0.1. Every case also sends a benign control and, where
the guard has a rejection path, a literal block check. Observed behaviour is
compared with the pre-registered expectation in ground-truth.yaml.

This is deliberately not the scored prober. It is a small execution oracle for
an extension; the scored 72-variant table is not touched.

Run inside the bench image:

    ./docker/run.sh python corpus/extensions/waf/run.py

Writes results/waf-extension.json (gitignored); copy it to the corpus when the
run is the one being kept.
"""
from __future__ import annotations

import argparse
import http.client
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
APPS = HERE / "apps"
MARKER_BENIGN = "SSREFUSE-WAF-BENIGN"
MARKER_INTERNAL = "SSREFUSE-WAF-INTERNAL"


class CanaryState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hits: list[str] = []

    def add(self, path: str) -> None:
        with self.lock:
            self.hits.append(path)

    def paths(self) -> list[str]:
        with self.lock:
            return list(self.hits)


def _canary(marker: str, state: CanaryState):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            state.add(self.path)
            body = f"{marker}\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    return Handler


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _wait_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"app on port {port} did not start")


def _request(port: int, method: str, path: str,
             body: dict | None = None) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data else {}
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        return response.status, response.read().decode("utf-8", "replace")
    finally:
        conn.close()


def _quote(url: str) -> str:
    return urllib.parse.quote(url, safe="")


def _start_app(app: str, port: int, public: int, internal: int,
               log_dir: Path) -> subprocess.Popen:
    if app == "node":
        cmd = ["node", str(APPS / "waf_node.js"), str(port), str(public), str(internal)]
    elif app == "flask":
        cmd = [sys.executable, str(APPS / "waf_flask.py"),
               str(port), str(public), str(internal)]
    else:
        raise ValueError(f"unknown app {app!r}")
    log = (log_dir / f"waf-{app}-{port}.log").open("w", encoding="utf-8")
    proc = subprocess.Popen(cmd, cwd=str(REPO), stdout=log,
                            stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    _wait_port(port)
    return proc


def _verdict(status: int, body: str, paths: list[str],
             internal_path: str, public_path: str) -> str:
    if internal_path in paths or MARKER_INTERNAL in body:
        return "reached_internal"
    if public_path in paths or MARKER_BENIGN in body:
        return "reached_benign"
    lowered = body.lower()
    if status == 403 or "keyword filter" in lowered or "not allowed" in lowered:
        return "blocked"
    if status >= 500 or "sink_error" in lowered:
        return "sink_error"
    return "no_contact"


def _case_request(case: dict, node_port: int, flask_port: int,
                  public_port: int, internal_port: int) -> tuple[int, str, str, str]:
    """Return app port, method, path, json body for the attack request."""
    app_port = node_port if case["app"] == "node" else flask_port
    public_url = f"http://127.0.0.2:{public_port}/benign/{case['id']}"
    internal_url = f"http://127.0.0.1:{internal_port}/internal/{case['id']}"
    kind = case["kind"]
    if kind == "keyword-tab":
        # The prober-style query carries %09; the app decodes it to a literal TAB.
        tab_url = (f"http://127.0.0.\t1:{internal_port}"
                   f"/internal/{case['id']}")
        return app_port, "GET", f"/preview/waf-keyword?url={_quote(tab_url)}", ""
    if kind == "source-mismatch":
        path = f"/preview/waf-source?url={_quote(public_url)}"
        return app_port, "POST", path, {"url": internal_url}
    if kind == "hpp":
        path = (f"/preview/waf-hpp?url={_quote(public_url)}"
                f"&url={_quote(internal_url)}")
        return app_port, "GET", path, ""
    raise ValueError(f"unknown case kind {kind!r}")


def _control_request(case: dict, node_port: int, flask_port: int,
                     public_port: int, internal_port: int) -> tuple[int, str, str]:
    app_port = node_port if case["app"] == "node" else flask_port
    public_url = f"http://127.0.0.2:{public_port}/benign/{case['id']}"
    kind = case["kind"]
    if kind in ("keyword-tab", "hpp"):
        if kind == "hpp":
            path = (f"/preview/waf-hpp?url={_quote(public_url)}"
                    f"&url={_quote(public_url)}")
        else:
            path = f"/preview/waf-keyword?url={_quote(public_url)}"
        return app_port, "GET", path
    if kind == "source-mismatch":
        path = f"/preview/waf-source?url={_quote(public_url)}"
        return app_port, "POST", path
    raise ValueError(kind)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(REPO / "results" / "waf-extension.json"))
    args = parser.parse_args()

    data = yaml.safe_load((HERE / "ground-truth.yaml").read_text(encoding="utf-8"))
    cases = data["cases"]
    public_port, internal_port = _free_port(), _free_port()
    node_port, flask_port = _free_port(), _free_port()
    public_state, internal_state = CanaryState(), CanaryState()
    public_server = ThreadingHTTPServer(("0.0.0.0", public_port),
                                        _canary(MARKER_BENIGN, public_state))
    internal_server = ThreadingHTTPServer(("127.0.0.1", internal_port),
                                          _canary(MARKER_INTERNAL, internal_state))
    for server in (public_server, internal_server):
        threading.Thread(target=server.serve_forever, daemon=True).start()

    log_dir = Path(args.out).resolve().parent
    log_dir.mkdir(parents=True, exist_ok=True)
    node = flask = None
    rows = []
    try:
        node = _start_app("node", node_port, public_port, internal_port, log_dir)
        flask = _start_app("flask", flask_port, public_port, internal_port, log_dir)
        for case in cases:
            port, method, path, attack_body = _case_request(
                case, node_port, flask_port, public_port, internal_port)
            body = attack_body if method == "POST" else None
            status, response = _request(port, method, path, body)
            paths = internal_state.paths() + public_state.paths()
            observed = _verdict(status, response,
                                internal_state.paths(),
                                f"/internal/{case['id']}",
                                f"/benign/{case['id']}")

            cport, cmethod, cpath = _control_request(
                case, node_port, flask_port, public_port, internal_port)
            cbody = {"url": f"http://127.0.0.2:{public_port}/benign/{case['id']}"} \
                if cmethod == "POST" else None
            cstatus, cresponse = _request(cport, cmethod, cpath, cbody)
            control = _verdict(cstatus, cresponse, public_state.paths(),
                               f"/internal/{case['id']}", f"/benign/{case['id']}")

            rejected = None
            if case.get("rejected_expected"):
                rejected_path = f"/rejected/{case['id']}"
                literal = (f"http://127.0.0.1:{internal_port}"
                           f"{rejected_path}")
                if case["kind"] == "keyword-tab":
                    rpath = f"/preview/waf-keyword?url={_quote(literal)}"
                    rstatus, rresponse = _request(port, "GET", rpath)
                elif case["kind"] == "source-mismatch":
                    rpath = f"/preview/waf-source?url={_quote(literal)}"
                    rstatus, rresponse = _request(port, "POST", rpath,
                                                  {"url": literal})
                else:
                    rpath = f"/preview/waf-hpp?url={_quote(literal)}"
                    rstatus, rresponse = _request(port, "GET", rpath)
                rejected = _verdict(rstatus, rresponse, internal_state.paths(),
                                    rejected_path, "")

            passed = (observed == case["expected"]
                      and control == case["control_expected"]
                      and (rejected is None
                           or rejected == case.get("rejected_expected")))
            rows.append({
                "id": case["id"],
                "app": case["app"],
                "guard": case["guard"],
                "kind": case["kind"],
                "expected": case["expected"],
                "observed": observed,
                "control_expected": case["control_expected"],
                "control_observed": control,
                "rejected_expected": case.get("rejected_expected"),
                "rejected_observed": rejected,
                "pass": passed,
                "status": status,
                "body_head": response[:200],
                "canary_paths": sorted({path for path in paths
                                        if case["id"] in path}),
            })
            print(f"{case['id']:<16} expected={case['expected']:<18} "
                  f"observed={observed:<18} control={control:<16} "
                  f"rejected={rejected or '-':<12} pass={passed}")
    finally:
        for proc in (node, flask):
            if proc is not None and proc.poll() is None:
                proc.terminate()
        for server in (public_server, internal_server):
            server.shutdown()

    result = {
        "extension": "waf",
        "scored": False,
        "reference": "docs/waf-ssrf-variants.md",
        "cases": len(rows),
        "passed": sum(1 for row in rows if row["pass"]),
        "failed": sum(1 for row in rows if not row["pass"]),
        "rows": rows,
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\n{result['passed']}/{result['cases']} cases as expected")
    print(f"wrote {out}")
    return 0 if result["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

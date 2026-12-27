#!/usr/bin/env python3
"""Real local DNS-rebinding proof for fast-mcp-telegram 0.30.1 residual.

Runs in a root network+mount namespace on WSL:
  unshare -nm /tmp/ssrefuse-venv/bin/python analysis/d3_dynamic_proofs/fastmcp_fixed_proof.py --setup

It reuses the local DNS server and canary from the existing B14 proof harness,
loads the shipped `_validate_url_security` from the 0.30.1 source with minimal
config stubs, performs the real validation and a real httpx request, and shows
that validation resolves once while httpx resolves again at fetch time.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SRC = REPO / "corpus" / "realworld" / "_src"
B14_PATH = REPO / "corpus" / "realworld" / "cve2026" / "b14_rebind_proof.py"
OUT = HERE / "fastmcp-rebind-results.json"
FIXED = SRC / "fast-mcp-telegram-0.30.1"
VULN = SRC / "fast-mcp-telegram-0.30.0"


def _b14():
    spec = importlib.util.spec_from_file_location("b14_rebind_proof", B14_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_security(source: Path):
    src_pkg = types.ModuleType("src")
    src_pkg.__path__ = []
    config_pkg = types.ModuleType("src.config")
    config_pkg.__path__ = []
    server_config = types.ModuleType("src.config.server_config")
    utils_pkg = types.ModuleType("src.utils")
    utils_pkg.__path__ = []
    error_handling = types.ModuleType("src.utils.error_handling")

    class Cfg:
        allow_http_urls = True
        block_private_ips = True

    class ServerMode:
        pass

    server_config.ServerMode = ServerMode
    server_config.cfg = lambda: Cfg()
    error_handling.log_and_build_error = lambda **kwargs: (False, str(kwargs))
    sys.modules.update({
        "src": src_pkg,
        "src.config": config_pkg,
        "src.config.server_config": server_config,
        "src.utils": utils_pkg,
        "src.utils.error_handling": error_handling,
    })
    path = source / "src" / "tools" / "messages" / "security.py"
    name = f"fastmcp_security_{source.name.replace('.', '_')}"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _child_rebind(b14) -> dict:
    sec = _load_security(FIXED)
    url = f"http://{b14.REBIND_HOST}:{b14.CANARY_PORT}/rebind-proof"
    ok, message = sec._validate_url_security(url)
    result = {"validation_ok": ok, "validation_error": message,
              "fetched": False, "url": url}
    if not ok:
        return result
    import httpx
    response = httpx.get(url, timeout=4.0, follow_redirects=False)
    result.update({
        "fetched": True, "status": response.status_code,
        "body": response.text[:200],
    })
    return result


def _child_blocked(b14) -> dict:
    sec = _load_security(FIXED)
    url = f"http://{b14.BLOCKED_HOST}:{b14.CANARY_PORT}/blocked-proof"
    ok, message = sec._validate_url_security(url)
    return {"validation_ok": ok, "validation_error": message, "url": url}


def _child_vuln(b14) -> dict:
    sec = _load_security(VULN)
    url = f"http://{b14.LOOPBACK_HOST}:{b14.CANARY_PORT}/vuln-proof"
    ok, message = sec._validate_url_security(url)
    result = {"validation_ok": ok, "validation_error": message, "fetched": False,
              "url": url}
    if not ok:
        return result
    import httpx
    response = httpx.get(url, timeout=4.0, follow_redirects=False)
    result.update({
        "fetched": True, "status": response.status_code,
        "body": response.text[:200],
    })
    return result


CHILDREN = {
    "fixed_rebind": _child_rebind,
    "fixed_blocked": _child_blocked,
    "vuln_fetch": _child_vuln,
}


def run_child(name: str, out_path: Path) -> int:
    b14 = _b14()
    result = CHILDREN[name](b14)
    if name == "fixed_rebind":
        result["source_exists"] = (FIXED / "src/tools/messages/security.py").exists()
    elif name == "vuln_fetch":
        result["source_exists"] = (VULN / "src/tools/messages/security.py").exists()
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--child", choices=sorted(CHILDREN))
    parser.add_argument("--out")
    parser.add_argument("--setup", action="store_true")
    args = parser.parse_args()
    if args.child:
        return run_child(args.child, Path(args.out))
    if not args.setup:
        parser.error("run with --setup under unshare -nm as root")
    b14 = _b14()
    tmp_dir, _resolv = b14.setup_netns()
    dns_state = b14.DnsState()
    canary_state = b14.CanaryState()
    b14.start_dns(dns_state)
    canary = b14.start_canary(canary_state)
    children = {}
    try:
        for name in ("fixed_rebind", "fixed_blocked", "vuln_fetch"):
            out_path = tmp_dir / f"{name}.json"
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()),
                 "--child", name, "--out", str(out_path)],
                capture_output=True, text=True, timeout=120,
            )
            if out_path.exists():
                children[name] = json.loads(out_path.read_text(encoding="utf-8"))
                children[name]["child_returncode"] = proc.returncode
            else:
                children[name] = {"child_failed": True,
                                  "returncode": proc.returncode,
                                  "stderr": proc.stderr[-1500:]}
    finally:
        canary.shutdown()
        subprocess.run(["umount", "/etc/resolv.conf"], check=False)
    rebind_dns = [q for q in dns_state.queries
                  if q["host"] == b14.REBIND_HOST and q.get("qtype") == 1]
    hits_by_path = {hit["path"] for hit in canary_state.hits}
    fixed = children["fixed_rebind"]
    blocked = children["fixed_blocked"]
    result = {
        "harness": ("real local DNS in a root network namespace; shipped fast-mcp-telegram "
                    "0.30.1 _validate_url_security followed by real httpx.get"),
        "resolver": "/etc/resolv.conf bind-mounted to 127.0.0.1 inside the namespace",
        "dns_queries": dns_state.queries,
        "canary": canary_state.hits,
        "children": children,
        "conclusion": {
            "rebind_validation_passed": bool(fixed.get("validation_ok")),
            "rebind_fetch_hit_canary": "/rebind-proof" in hits_by_path,
            "rebind_first_answer_public": bool(
                rebind_dns and rebind_dns[0].get("answer") == b14.PUBLIC_IP),
            "rebind_second_answer_loopback": bool(
                len(rebind_dns) > 1 and rebind_dns[1].get("answer") == "127.0.0.1"),
            "blocked_validation_rejected": not bool(blocked.get("validation_ok")),
            "blocked_fetch_hit_canary": "/blocked-proof" in hits_by_path,
            "vuln_fetch_hit_canary": "/vuln-proof" in hits_by_path,
        },
    }
    OUT.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result["conclusion"], indent=2))
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

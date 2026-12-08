# Docker bench

The host needs Docker only. The image carries the three runtimes the corpus
measures, pinned so the PHP security floor is enforced rather than remembered:

| runtime | version | why |
|---|---|---|
| PHP | 8.4.27 (`sha256:d63e8b80...`) | the floor in `corpus/ground-truth.yaml`; below it the lab would be served by a build affected by CVE-2026-109618/109619 |
| Node | 24.19.0 (`sha256:a9f5f7c9...`) | the exact version the JavaScript lab was measured on; the lab uses only the standard library |
| Python | 3.13 (Debian trixie) | satisfies `pyproject.toml` and runs semgrep 1.181.0 from the lock file |

## Build and run

```sh
./docker/run.sh --build preflight
./docker/run.sh validate
./docker/run.sh selftest
./docker/run.sh probe
./docker/run.sh scan
./docker/run.sh report
```

`report` will say the LLM tier was not run unless `judge` has produced
judgements. The judge is the only phase that needs the network; it reads source
and writes JSON, and never starts a lab:

```sh
./docker/run.sh --network judge --provider deepseek --effort off  --rounds 2
./docker/run.sh --network judge --provider deepseek --effort high --rounds 2
./docker/run.sh report
```

If the key is in `.env`, `--network` injects it with Docker's `--env-file`
instead of mounting the file into the container.

The test suite runs without the network:

```sh
./docker/run.sh test
```

## Isolation model

Two boundaries, not one:

**Outer container.** The run script uses:

- `--network none` for `validate`, `preflight`, `selftest`, `probe`, `scan`,
  `report`, and `test`;
- `--user <host uid>:<host gid>` and `--cap-drop ALL`, so the container process
  is not root and holds no capabilities;
- `--read-only` root filesystem, with `tmpfs` on `/tmp` and `/run`;
- `--init`, plus `--pids-limit`, `--memory`, `--cpus` and a file-descriptor
  limit, so a runaway lab cannot exhaust the host;
- source mounted **read-only**; the phase that runs a lab gets only its own
  results subdirectory writable (`results/probe` or `results/selftest`), and
  `.cache` is mounted only for `judge`;
- no Docker socket, no `--privileged`, no host PID/network namespace.

A compromised lab can write its own probe directory and logs. It cannot write
`results/static-runs.json`, `results/report.md`, or the LLM cache: those paths
are read-only or absent in the container that runs the lab.

**Inner namespace.** `ssrefuse` still runs its own `unshare -r -n -m`, exactly
as on a host: a user namespace, a network namespace with only loopback and the
testbed aliases, and a mount namespace for `/etc/resolv.conf`. `selftest`
asserts that `1.1.1.1:443` does not connect and `example.com` does not resolve
before any measurement is allowed to continue.

`--security-opt seccomp=unconfined` is the one deliberate relaxation: Docker's
default seccomp profile blocks `unshare(2)`. The flags above compensate, but if
you need the default profile, the alternative is a custom profile that allows
the namespace and mount syscalls `unshare` needs.

## Why PHP 8.4.27 matters

The PHP lab is fed attacker-shaped input by design. PHP builds before 8.4.27 are
affected by CVE-2026-109618 and CVE-2026-109619 (unauthenticated RCE, CVSS v4.0
9.2). The image pins 8.4.27 and `preflight` refuses a lower version, so the
benchmark does not turn a known RCE into a property of the host.

## Notes

- The image does not contain the repository. The run script mounts only the
  runtime inputs read-only at `/work` (`ssrefuse/`, `corpus/labs/`,
  `corpus/static_only/`, the ground-truth file, `rules/`, `tests/` and the two
  config files); this keeps `.env`, `.git/` and `corpus/realworld/_src/` out of
  both the build context and the probe container.
- The only writable host paths are the phase's results subdirectory and, for
  `judge`, `.cache/`. Treat them as data, not as code.
- On Linux, the results directory must be writable by the uid chosen by
  `SSREFUSE_UID`. On Docker Desktop/WSL the bind mount is world-writable, so the
  default works.

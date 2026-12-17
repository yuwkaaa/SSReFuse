#!/usr/bin/env bash
#
# Run the SSReFuse bench inside a disposable, networkless container.
#
#   ./docker/run.sh --build preflight
#   ./docker/run.sh validate
#   ./docker/run.sh selftest
#   ./docker/run.sh probe
#   ./docker/run.sh scan
#   ./docker/run.sh report
#
# The LLM judge is the one phase that needs the network. It reads source and
# writes judgements; it never starts a lab. Ask for that explicitly:
#
#   ./docker/run.sh --network judge --provider deepseek --effort off --rounds 2
#
# Anything not recognised as a CLI subcommand is passed through unchanged, so
# `./docker/run.sh python -m ssrefuse.cli validate` also works.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SSREFUSE_IMAGE:-ssrefuse-bench:local}"
BUILD=0
NETWORK="none"

usage() {
  cat <<'EOF'
usage: docker/run.sh [--build] [--network] <command> [args...]

  --build     rebuild the image before running
  --network   attach a Docker bridge (needed only for `judge`, which does not
              execute the labs). Default is --network none.
  <command>   validate | preflight | selftest | probe | scan | report | judge |
              leakage | all | test, or an explicit command such as
              `python -m ssrefuse.cli validate`.

Environment:
  SSREFUSE_IMAGE   image tag (default ssrefuse-bench:local)
  SSREFUSE_UID     uid to run as (default: current uid)
  SSREFUSE_GID     gid to run as (default: current gid)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build) BUILD=1; shift ;;
    --network) NETWORK="bridge"; shift ;;
    --network=none) NETWORK="none"; shift ;;
    --network=bridge) NETWORK="bridge"; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    *) break ;;
  esac
done

if [[ $# -eq 0 ]]; then
  usage
  exit 2
fi

# Remember the phase before the short command is translated. The phase decides
# which host path is writable: a lab that can write the whole results tree can
# poison the static results or the report, so probe/selftest get only their own
# subdirectory.
RAW=("$@")
PHASE="${RAW[0]:-}"
if [[ "$PHASE" == "python" && "${RAW[1]:-}" == "-m" \
      && "${RAW[2]:-}" == "ssrefuse.cli" ]]; then
  PHASE="${RAW[3]:-}"
fi

case "${1:-}" in
  validate|preflight|selftest|probe|scan|report|judge|leakage|all)
    set -- python -m ssrefuse.cli "$@"
    ;;
  test)
    set -- python -m pytest -p no:cacheprovider tests -q
    ;;
esac

if [[ "$BUILD" -eq 1 ]] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  docker build -f "$REPO_ROOT/docker/Dockerfile" -t "$IMAGE" "$REPO_ROOT"
fi

mkdir -p "$REPO_ROOT/results"
if [[ "$PHASE" == "probe" ]]; then
  mkdir -p "$REPO_ROOT/results/probe"
elif [[ "$PHASE" == "selftest" ]]; then
  mkdir -p "$REPO_ROOT/results/selftest"
fi
if [[ "$PHASE" == "judge" ]]; then
  mkdir -p "$REPO_ROOT/.cache"
fi

RUN_UID="${SSREFUSE_UID:-$(id -u)}"
RUN_GID="${SSREFUSE_GID:-$(id -g)}"
if [[ "$RUN_UID" -eq 0 ]]; then
  echo "refusing to run as uid 0: the inner unshare -r needs an unprivileged user" >&2
  echo "namespace, and --cap-drop ALL removes the uid_map capability root would need." >&2
  echo "Set SSREFUSE_UID/SSREFUSE_GID to a non-root account." >&2
  exit 1
fi

MOUNTS=(
  -v "$REPO_ROOT/ssrefuse:/work/ssrefuse:ro"
  -v "$REPO_ROOT/corpus/labs:/work/corpus/labs:ro"
  -v "$REPO_ROOT/corpus/static_only:/work/corpus/static_only:ro"
  -v "$REPO_ROOT/corpus/ground-truth.yaml:/work/corpus/ground-truth.yaml:ro"
  -v "$REPO_ROOT/rules:/work/rules:ro"
  -v "$REPO_ROOT/tests:/work/tests:ro"
  -v "$REPO_ROOT/.gitignore:/work/.gitignore:ro"
  -v "$REPO_ROOT/.env.example:/work/.env.example:ro"
)
# The robustness evidence is generated on the host because it needs the API key;
# the report reads it when present. Do not create the path if it is absent: a
# Docker bind mount of a missing host directory would silently create it.
if [[ -d "$REPO_ROOT/corpus/robustness" ]]; then
  MOUNTS+=(-v "$REPO_ROOT/corpus/robustness:/work/corpus/robustness:ro")
fi
# Unscored extensions (WAF/request-filter variants) are separate from the
# scored labs; the runner starts its own canaries in the networkless container.
if [[ -d "$REPO_ROOT/corpus/extensions" ]]; then
  MOUNTS+=(-v "$REPO_ROOT/corpus/extensions:/work/corpus/extensions:ro")
fi

# Held-out E3 benchmark (D2 controlled apps) is separate from the D1 labs and
# is only read by the explicit held-out runner.
if [[ -d "$REPO_ROOT/corpus/heldout" ]]; then
  MOUNTS+=(-v "$REPO_ROOT/corpus/heldout:/work/corpus/heldout:ro")
fi

# The phase that runs untrusted lab code gets a read-only results tree and one
# writable subdirectory. Everything else (scan, report, judge, test) does not
# execute a lab and can have the whole tree writable.
if [[ "$PHASE" == "probe" || "$PHASE" == "selftest" ]]; then
  MOUNTS+=(-v "$REPO_ROOT/results:/work/results:ro")
  MOUNTS+=(-v "$REPO_ROOT/results/$PHASE:/work/results/$PHASE:rw")
else
  MOUNTS+=(-v "$REPO_ROOT/results:/work/results:rw")
fi

# The LLM cache is only needed by the judge. Not mounting it into probe keeps a
# compromised lab from pre-seeding answers the judge would later read.
if [[ "$PHASE" == "judge" ]]; then
  MOUNTS+=(-v "$REPO_ROOT/.cache:/work/.cache:rw")
fi
for file in pyproject.toml pytest.ini; do
  if [[ -f "$REPO_ROOT/$file" ]]; then
    MOUNTS+=(-v "$REPO_ROOT/$file:/work/$file:ro")
  fi
done

if [[ "$NETWORK" != "none" ]]; then
  echo "WARNING: network is enabled for this run." >&2
  echo "         Use it only for \`judge\`; that phase reads source and does not" >&2
  echo "         start Python/Node/PHP labs." >&2
  if [[ -f "$REPO_ROOT/.env" ]]; then
    MOUNTS+=(--env-file "$REPO_ROOT/.env")
  fi
fi

# --security-opt seccomp=unconfined is required because Docker's default
# profile blocks the unshare(2) the project uses for its user/network/mount
# namespaces. The other flags compensate: non-root, no capabilities, no
# network, read-only root, no host Docker socket, source mounted read-only.
exec docker run --rm \
  --name "ssrefuse-bench-$$" \
  --init \
  --network "$NETWORK" \
  --user "$RUN_UID:$RUN_GID" \
  --cap-drop ALL \
  --security-opt seccomp=unconfined \
  --read-only \
  --pids-limit 512 \
  --memory 4g \
  --memory-swap 4g \
  --cpus 4 \
  --ulimit nofile=4096:4096 \
  --tmpfs /tmp:rw,noexec,nosuid,size=1g \
  --tmpfs /run:rw,noexec,nosuid,size=64m \
  -e PYTHONDONTWRITEBYTECODE=1 \
  -e HOME=/tmp \
  -e SEMGREP_SEND_METRICS=off \
  -e USER=ssrefuse \
  -e LOGNAME=ssrefuse \
  "${MOUNTS[@]}" \
  -w /work \
  "$IMAGE" "$@"

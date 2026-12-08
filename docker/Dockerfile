# syntax=docker/dockerfile:1
#
# One image with the three runtimes the corpus measures, pinned to the versions
# the project declares:
#   - PHP 8.4.27: the security floor in corpus/ground-truth.yaml. Below this the
#     lab would be served by a build affected by CVE-2026-109618/109619 while
#     being fed attacker-shaped input.
#   - Node 24.19.0: the exact version the JavaScript lab was measured on. The
#     lab uses only the standard library, so no npm tree is installed. Pinning
#     the measured version keeps the run comparable. (The js-015 control failure
#     is not a Node-version issue: it reproduces on both 24.19.0 and 24.23.0 and
#     is still under investigation.)
#   - Python 3.13 from Debian trixie: satisfies pyproject's >=3.11 and runs
#     semgrep 1.181.0 from the lock file.
#
# The repository is not baked into the image. It is mounted read-only at run
# time by docker/run.sh, which keeps source, secrets and build context apart.

FROM php:8.4.27-cli@sha256:d63e8b80cd4c6cfd01cfa7c910522e299cdc7ca1a2b6d6563db48df3c17e6c55 AS bench

ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      iproute2 \
      libstdc++6 \
      make \
      python3 \
      python3-pip \
      python3-venv \
      util-linux \
 && rm -rf /var/lib/apt/lists/*

# Node's official slim image carries the binary; the lab imports nothing else.
# Copying the binary keeps the PHP base (and its extensions/libs) intact.
COPY --from=node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df /usr/local/bin/node /usr/local/bin/node

# A named user makes the container non-root by default. The run script can
# override the uid/gid to match the host so bind-mounted results stay writable.
RUN useradd --create-home --uid 1000 --shell /bin/bash ssrefuse

RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    SEMGREP_SEND_METRICS=off

COPY requirements-lock.txt /tmp/requirements-lock.txt
RUN pip install --no-cache-dir --upgrade pip \
 && pip install --no-cache-dir -r /tmp/requirements-lock.txt \
 && rm -f /tmp/requirements-lock.txt

COPY docker/entrypoint.sh /usr/local/bin/ssrefuse-entrypoint
RUN chmod 0755 /usr/local/bin/ssrefuse-entrypoint

WORKDIR /work
USER ssrefuse

ENTRYPOINT ["/usr/local/bin/ssrefuse-entrypoint"]
CMD ["python", "-m", "ssrefuse.cli", "validate"]

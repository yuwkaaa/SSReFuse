# OWASP Juice Shop — real-world SSRF proof

This directory is a real-application sanity check, not part of the scored
72-variant corpus. Juice Shop has no per-variant ground truth, so it cannot
enter the precision/recall table; it answers a different question: does the
SSRF bug class show up in code nobody wrote for this project?

## Target and provenance

| item | value |
|---|---|
| application | OWASP Juice Shop v20.1.1 |
| image | `bkimminich/juice-shop@sha256:cd58d79c5cb4d82f22fbaf616f9ff43bbd04ba630cd6b448a9ed99cf652fcebf` |
| image source | <https://github.com/juice-shop/juice-shop> |
| image revision label | `f915bdd` |
| GitHub release | <https://github.com/juice-shop/juice-shop/releases/tag/v20.1.1> (commit `f915bdd`) |
| vulnerable endpoint | `POST /profile/image/url`, body field `imageUrl` |
| vulnerable code | `routes/profileImageUrlUpload.ts`, which passes the user URL to the HTTP client |

The image was checked before use:

- Docker Hub namespace `bkimminich` is the official Juice Shop image named in
  the project README (`docker pull bkimminich/juice-shop`).
- OCI labels name the maintainer (`bjoern.kimminich@owasp.org`), the vendor
  (OWASP), the source repository, version `20.1.1`, and revision `f915bdd`.
- The GitHub release `v20.1.1` points at commit `f915bdd`, matching the label.
- The image runs as uid 65532, has no shell in `PATH`, and its layer history is
  a Node app plus a distroless-style base, not a shell installer.
- The image is pinned by digest in `docker-compose.yml`; the tag is not trusted
  to stay on the same bytes.

The PoC and canary use the official `python:3.13-slim` image, also pinned by
digest.

## The bug

The profile-image URL feature takes an `imageUrl` from the authenticated user
and asks the server to download it:

```ts
const url = req.body.imageUrl
const imageRequest = request.get(url)   // no allowlist, no scheme check
```

A user who can reach the profile page can therefore make the Juice Shop server
issue an HTTP request to any host the server can reach. In a real deployment
that is the cloud metadata service or an internal admin endpoint; in this lab
it is the canary container.

## The proof

`run.sh` starts three services on an **internal** Docker network:

- `juice-shop` — the target, pinned by digest, not published to the host;
- `canary` — an HTTP server on `canary:8080`, not published to the host;
- `poc` — registers a user, logs in, and submits
  `http://canary:8080/ssrf-proof` as the profile image URL.

The canary is not reachable from a browser on the host: it has no published
port. The only way a line can appear in `logs/canary.log` is that the Juice
Shop server made the request. That is the SSRF proof.

```sh
./run.sh
```

Expected output:

```text
profile/image/url -> HTTP 200
SSRF CONFIRMED
target=OWASP Juice Shop v20.1.1
endpoint=POST /profile/image/url
payload=http://canary:8080/ssrf-proof
canary=2026-... 172.x.x.x /ssrf-proof ua='node'
```

The result is also written to `logs/poc-result.txt`.

The PoC additionally submits the official challenge URL
`http://localhost:3000/solve/challenges/server-side?key=tRy_H4rd3r_n0thIng_iS_Imp0ssibl3`.
That path is self-targeted and has an extra prerequisite (the "juicy malware"
step in the official challenge), so it is reported as a bonus, not as the
proof.

## Isolation and safety

- The Compose network is `internal: true`: no service has a route to the
  internet or to the host.
- No ports are published. The host cannot reach Juice Shop or the canary.
- The canary and PoC run read-only with `cap_drop: [ALL]`,
  `no-new-privileges`, a tmpfs `/tmp`, and memory/PID limits.
- Juice Shop runs with `cap_drop: [ALL]` and `no-new-privileges`; its
  filesystem stays writable because the app writes its SQLite database and
  uploads.
- The PoC only contacts `juice-shop:3000` and the internal canary. It never
  contacts an external target.

Do not publish this lab or run it on a network with untrusted peers. Juice Shop
is intentionally vulnerable; the only safe place for it is an isolated lab.

## Static-detector note

The route uses the deprecated `request` package (`request.get(url)`). The
repository's JavaScript inventory currently lists `fetch`, `http.get`, `axios`,
`got`, `superagent`, `needle` and the curl subprocess, but not `request`. This
real-world route is therefore a static false negative for the current rules.
The dynamic proof is independent of that; adding `request` to the inventory is
a concrete next step for the detector, and the gap is reported rather than
hidden.

## What this adds to the paper

It is a real-world example of the same class the corpus measures: a user URL
reaching an HTTP client with no effective guard. It is deliberately kept out
of the 72-variant P/R table, because that table requires a label a prober
reproduced and a per-variant guard taxonomy; Juice Shop has neither.

# aegis-server

Receives `POST /run` from the client SDK (`sdk/test-sdk-server.mjs`), merges
the job's `env` on top of its own process env, and spawns `aegis-core`
(currently `krun-bin`) with the result. See the flow diagram in the original
request for the full picture; this file covers only how to run and verify it.

## Known gap: `aegis-core` today is Windows-only

`krun-bin` (the closest thing to `aegis-core` in this repo) links against
`krun.dll` and is built by `build.ps1` for Windows/WHP specifically. A
standard GCP Compute Engine Linux instance can't run that `.exe` as-is.
Nothing here changes that — `AEGIS_CORE_CMD` (below) is left configurable
specifically so this server/SDK layer works unmodified once a Linux/KVM
build of the sandbox binary exists; building that binary is out of scope for
this change (it's VM-runtime/cross-platform work, not the SDK/server plumbing
that was asked for).

## Credential flow (what changed, and its limits)

The `/run` spec says `env = {...process.env, ...job.env}`, which would put
the real `CLAUDE_CODE_OAUTH_TOKEN`/`GITHUB_TOKEN` straight into aegis-core's
environment. To get the "sandbox never needs the real credential" model from
the architecture doc instead:

1. The general merge still happens exactly as specified, for every env key.
2. For the two known credential keys only, the *real* value is written to
   `mitm/tokens.json` (git-ignored, keyed by destination host) instead of
   being handed to aegis-core. aegis-core's actual env gets a fixed
   placeholder in their place (`aegis-placeholder-anthropic-token` /
   `aegis-placeholder-github-token`), plus `HTTP_PROXY`/`HTTPS_PROXY`
   pointing at the proxy.
3. `mitm/aegis_addon.py` (a mitmproxy addon) rewrites the `Authorization`
   header back to the real value, but only for requests whose host exactly
   matches an entry in `tokens.json`.

**Reaching the proxy from the guest, and trusting it** — previously flagged
as unsolved, now wired up via two additions to `krun-bin`/`libkrun` (see the
repo's top-level history, not this file, for those):

- `--gateway-proxy-port <port>` hairpins a guest connection to the usernat
  virtual gateway (`192.168.127.1`, handed out via DHCP as the guest's
  default route) on `<port>` straight to the host's own loopback on that
  same port. `buildCoreArgs` passes `MITM_PORT` here, and `GUEST_PROXY_URL`
  (what actually goes into the guest's `HTTP_PROXY`/`HTTPS_PROXY`) points at
  the gateway, not `127.0.0.1` — `127.0.0.1` from the guest's own point of
  view is its own loopback, not the host's.
- `--virtiofs aegis-ca=<mitmproxy confdir>` shares mitmproxy's CA cert
  directory into the guest; the wrapped task (`wrapTaskWithCaTrust`) mounts
  it at `/mnt/aegis-ca` and exports `SSL_CERT_FILE`/`CURL_CA_BUNDLE`/
  `NODE_EXTRA_CA_CERTS`/`GIT_SSL_CAINFO` before running the caller's actual
  `task`, so `curl`/Node/git-over-https/most OpenSSL-based tools trust the
  MITM without a TLS validation error. Anything with its own independent
  trust store (not respecting those env vars) is still not covered.

**Still not verified live**: this chain (gateway hairpin + virtiofs CA
share + env-var trust) compiles and is code-reviewed, but hasn't been
exercised against a real booted guest — VM console output wasn't
observable during testing (see repo history), independent of this feature.
Treat it as implemented-but-unconfirmed until run against a real guest.

## Running on GCP (aegis-server)

```bash
cd aegis-server
pip install mitmproxy   # once
mitmdump -s mitm/aegis_addon.py -p 8080 --set confdir=~/.mitmproxy &
# first run generates ~/.mitmproxy/mitmproxy-ca-cert.pem -- that's the dir
# --virtiofs shares into the guest, so start this before the first /run.

# AEGIS_CORE_CMD defaults to <repo>/target/debug/krun-bin(.exe); override if
# aegis-core lives elsewhere.
node server.mjs
```

Env vars `server.mjs` reads:

| Var | Default |
|---|---|
| `AEGIS_PORT` | `7891` |
| `AEGIS_CORE_CMD` | `<repo>/target/debug/krun-bin[.exe]` |
| `AEGIS_PROFILES_PATH` | `aegis-server/profiles.json` |
| `AEGIS_MITM_TOKENS_PATH` | `aegis-server/mitm/tokens.json` |
| `AEGIS_MITM_PORT` | `8080` — must match mitmdump's own `-p` |
| `AEGIS_MITM_CA_DIR` | `~/.mitmproxy` — must match mitmdump's `confdir` |

`profiles.json` entries also take `allowHost`/`denyHost` (SNI-based, see the
repo's egress-filtering work) alongside the existing `allowCidr`/`denyCidr` —
the shipped `default` profile allows only `api.anthropic.com` and
`api.github.com`.

## Running the client (Mac)

```bash
cd sdk
AEGIS_SERVER_URL=http://<gcp-host>:7891 \
CLAUDE_CODE_OAUTH_TOKEN=sk-ant-... \
GITHUB_TOKEN=ghp_... \
node test-sdk-server.mjs "echo hello from aegis" default
```

## Example `/run` request

```
POST /run HTTP/1.1
Content-Type: application/json

{
  "profile": "default",
  "task": "echo hello from aegis",
  "env": {
    "CLAUDE_CODE_OAUTH_TOKEN": "sk-ant-...",
    "GITHUB_TOKEN": "ghp_..."
  }
}
```

Response (`202 Accepted`):

```json
{ "jobId": "...", "pid": 12345, "profile": "default", "log": "aegis-server/logs/<jobId>.log" }
```

## Verifying aegis-core received the merged environment

`aegis-server/logs/<jobId>.log` has aegis-core's own stdout/stderr. To check
what env actually reached the guest workload specifically (not just
aegis-core's own host process env), make the job's `task` something like
`env` or `env | grep TOKEN` — its output lands in that same log file.

## Verifying the MITM proxy

1. `cat aegis-server/mitm/tokens.json` after a `/run` call with credentials —
   confirms `server.mjs` registered the real token, keyed by host.
2. `mitmdump`'s own console output logs every request it sees; a request to
   `api.anthropic.com`/`api.github.com` whose `Authorization` header changed
   between the request log and what actually left the proxy confirms the
   swap. `mitmdump -s mitm/aegis_addon.py -p 8080 -v` for more detail.
3. Simplest end-to-end check without a full guest: point a local client at
   the proxy directly —
   `curl -x http://127.0.0.1:8080 -H "Authorization: Bearer aegis-placeholder-anthropic-token" https://api.anthropic.com/v1/...`
   and confirm (via `mitmdump`'s log, or a request-echo endpoint) that the
   header mitmproxy forwarded was the real token, not the placeholder.

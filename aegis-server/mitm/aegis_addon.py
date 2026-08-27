# mitmproxy addon: swaps a job's placeholder credential for the real token,
# per outbound request, based on the destination host only. tokens.json is
# written by aegis-server/server.mjs (never committed -- see .gitignore) and
# is re-read whenever it changes, so a new /run job's tokens take effect
# without restarting mitmdump.
#
# Run with: mitmdump -s aegis_addon.py -p 8080
#
# Known limitation: this only rewrites headers on requests mitmproxy can
# already see the plaintext of, which for HTTPS means the guest's TLS client
# must trust mitmproxy's CA (`~/.mitmproxy/mitmproxy-ca-cert.pem`) --
# installing that trust anchor inside the guest image is not done here (it's
# guest/rootfs territory, out of scope for this change).
import json
import os

from mitmproxy import http

TOKENS_PATH = os.environ.get(
    "AEGIS_MITM_TOKENS_PATH",
    os.path.join(os.path.dirname(__file__), "tokens.json"),
)

_cache = {"mtime": None, "data": {}}


def _load_tokens():
    try:
        mtime = os.path.getmtime(TOKENS_PATH)
    except OSError:
        return {}
    if mtime != _cache["mtime"]:
        try:
            with open(TOKENS_PATH, "r", encoding="utf-8") as f:
                _cache["data"] = json.load(f)
            _cache["mtime"] = mtime
        except (OSError, json.JSONDecodeError) as e:
            print(f"[aegis-addon] failed to read {TOKENS_PATH}: {e}")
    return _cache["data"]


def request(flow: http.HTTPFlow) -> None:
    entry = _load_tokens().get(flow.request.pretty_host)
    if not entry:
        return
    header, match, replace = entry["header"], entry["match"], entry["replace"]
    if flow.request.headers.get(header) == match:
        flow.request.headers[header] = replace

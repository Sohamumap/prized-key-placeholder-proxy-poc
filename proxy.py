"""Placeholder-key proxy: code in a sandbox only ever sees fake keys like PRIZED_KEY_OPENAI.

On the way out, the proxy swaps a placeholder for the real secret only when the request
goes to a host that secret is allowed for. A placeholder sent anywhere else (a pastebin,
an attacker URL) is blocked and the real value never leaves. Logs never contain secrets.
"""
import re
from urllib.parse import urlparse

PLACEHOLDER = re.compile(r"PRIZED_KEY_[A-Z0-9_]+")


class Vault:
    def __init__(self, secrets):
        self._s = secrets  # name -> {"value": ..., "hosts": [...]}

    def lookup(self, name):
        return self._s.get(name)


def host_ok(host, allowed):
    return any(host == a or (a.startswith("*.") and host.endswith(a[1:])) for a in allowed)


def redact(text, vault_values):
    for v in vault_values:
        text = text.replace(v, "[REDACTED]")
    return text


class Proxy:
    def __init__(self, vault):
        self.vault, self.log = vault, []

    def forward(self, method, url, headers, body=""):
        host = urlparse(url).hostname or ""
        blob = " ".join(headers.values()) + " " + body + " " + url
        names = set(PLACEHOLDER.findall(blob))
        out_h, out_b = dict(headers), body
        for n in names:
            sec = self.vault.lookup(n)
            if sec is None:
                return self._deny(method, url, f"unknown placeholder {n}")
            if not host_ok(host, sec["hosts"]):
                return self._deny(method, url, f"{n} may not be sent to {host}")
            out_h = {k: v.replace(n, sec["value"]) for k, v in out_h.items()}
            out_b = out_b.replace(n, sec["value"])
        self.log.append({"method": method, "url": url, "decision": "forwarded", "keys": sorted(names)})
        return {"forwarded": True, "headers": out_h, "body": out_b}

    def _deny(self, method, url, why):
        self.log.append({"method": method, "url": url, "decision": "blocked", "why": why})
        return {"forwarded": False, "why": why}

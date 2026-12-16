from proxy import Vault, Proxy, redact
V = Vault({"PRIZED_KEY_A": {"value": "REAL", "hosts": ["api.a.com", "*.cdn.com"]}})

def test_swaps_for_allowed_host():
    r = Proxy(V).forward("GET", "https://api.a.com/x", {"Authorization": "Bearer PRIZED_KEY_A"})
    assert r["forwarded"] and r["headers"]["Authorization"] == "Bearer REAL"

def test_wildcard_host():
    assert Proxy(V).forward("GET", "https://img.cdn.com/x", {"k": "PRIZED_KEY_A"})["forwarded"]

def test_blocks_other_host_in_body_or_url():
    p = Proxy(V)
    assert not p.forward("POST", "https://evil.com", {}, "PRIZED_KEY_A")["forwarded"]
    assert not p.forward("GET", "https://evil.com/?k=PRIZED_KEY_A", {})["forwarded"]

def test_lookalike_host_blocked():
    assert not Proxy(V).forward("GET", "https://api.a.com.evil.net/", {"k": "PRIZED_KEY_A"})["forwarded"]

def test_unknown_placeholder():
    assert "unknown" in Proxy(V).forward("GET", "https://api.a.com", {"k": "PRIZED_KEY_B"})["why"]

def test_log_has_no_secret_and_redact():
    p = Proxy(V); p.forward("GET", "https://api.a.com", {"k": "PRIZED_KEY_A"})
    assert "REAL" not in str(p.log)
    assert redact("x REAL y", ["REAL"]) == "x [REDACTED] y"

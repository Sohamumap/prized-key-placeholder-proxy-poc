# Placeholder API key proxy for sandboxes

**An independent proof of concept for Prized, built by Soham Umap ([Narrator Systems](https://narrator.systems)).**

> I am not affiliated with Prized. I read your public site and launch post, worked out a problem I think you are likely to face as you grow, and built a small working answer to it. Everything here runs on made-up sample data. Nothing comes from your systems.

## What I understand you do

Prized gives developers and agents ready-made cloud boxes to run code in. Its boxes use placeholder API keys, so the real keys stay outside the box.

## The problem I think you face

A placeholder only protects a key if the swap is careful. If the proxy replaces the placeholder in every outgoing request, a prompt-injected agent or a malicious package can simply send `PRIZED_KEY_OPENAI` to its own server and receive the real key. Secrets also leak the other way, when an upstream error message echoes the key back into logs the user or the agent can read.

## What this proof of concept does

- Finds placeholders anywhere in a request: headers, body or query string.
- Swaps a placeholder for the real secret only when the destination host is on that secret's allowlist (exact or wildcard), and blocks everything else, including look-alike hosts such as api.a.com.evil.net.
- Blocks unknown placeholders instead of passing them through.
- Keeps the proxy log free of real values and redacts any secret echoed back in a response.

## How it works

```mermaid
flowchart TD
    A[Code in the box sends a request] --> B[Proxy scans headers, body and URL for PRIZED_KEY_*]
    B --> C{Any placeholders?}
    C -->|no| F[Forward unchanged]
    C -->|yes| D{Known secret and host on its allowlist?}
    D -->|no| X[Block request, log reason, real key never sent]
    D -->|yes| E[Swap placeholder for real key]
    E --> F
    F --> G[Upstream API]
    G --> H[Redact any secret echoed in the response]
    H --> I[Response back to the box]
```

## Architecture

```mermaid
flowchart LR
    BOX[Sandbox: only placeholders] --> PX[Egress proxy]
    PX --> VA[(Vault: secret + allowed hosts)]
    PX --> LOG[Proxy log, no secrets]
    PX -->|allowed host| API[OpenAI / GitHub / ...]
    PX -.->|blocked| EVIL[Unknown host]
```

## Run it

Needs Python 3.10 or newer. No other packages are needed except `pytest` for the tests.

```bash
python3 demo.py          # runs the end-to-end demo on the sample data
python3 -m pytest -q     # runs the tests (6 passed)
```

## Demo output

```text
FORWARD https://api.openai.com/v1/responses
FORWARD https://raw.githubusercontent.com/x/y/main/a.py
BLOCK   https://pastebin.example/api  (PRIZED_KEY_OPENAI may not be sent to pastebin.example)
BLOCK   https://evil.example/?t=PRIZED_KEY_GITHUB  (PRIZED_KEY_GITHUB may not be sent to evil.example)
BLOCK   https://api.openai.com/v1/x  (unknown placeholder PRIZED_KEY_STRIPE)

Real secrets in proxy log: False
Upstream error echoed back, redacted: 401: bad key [REDACTED]
```

## What's in the repo

| File | What it does |
|---|---|
| `proxy.py` | Vault, host allowlist check, Proxy.forward and redact |
| `demo.py` | Five requests: two allowed, three blocked, plus log and redaction checks |
| `tests/` | Tests for swapping, wildcards, look-alike hosts, unknown keys and log hygiene |

## What I inferred, and the limits

I inferred this from Prized's public note that its boxes use placeholder API keys. I don't know how your proxy matches hosts today, so the allowlist model here is my assumption. Real deployments also need TLS interception or an SDK hook to see the request, which this POC leaves out.

This is a starting point, sized to show the approach in an afternoon's read, not a finished product. In a real engagement I would build it against your actual stack, data and edge cases.

## Work with me

I'm Soham Umap, founder of [Narrator Systems](https://narrator.systems). I build practical AI agents and automation, and I'd be glad to take this further with your team, whether that means hardening this idea, building something adjacent, or a written review of where your product could improve.

- Website: [narrator.systems](https://narrator.systems)
- GitHub: [@Sohamumap](https://github.com/Sohamumap)

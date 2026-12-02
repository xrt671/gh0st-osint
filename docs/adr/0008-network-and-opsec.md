# ADR 0008 — Centralized networking and OPSEC policy

- Status: accepted

## Decision

- The WebView has no network access: the CSP restricts `connect-src` to IPC. No remote content is
  ever loaded in the interface.
- Every request goes out through `ghost-net` (Rust): per-source rate limiting, TTL cache, retries
  with backoff, optional SOCKS5/HTTP proxy and DNS over HTTPS by default.
- Each source declares an OPSEC class:

| Class | Meaning | Default |
|---|---|---|
| `Local` | No network | Allowed |
| `ThirdPartyPassive` | Queries a third party, not the target | Allowed |
| `TargetIndirect` | The target may see the query through a resolver (DNS) | Allowed |
| `TargetDirect` | Direct contact with the target's infrastructure | **Blocked** |

- Each investigation has an OPSEC profile that limits the allowed classes. The UI shows the
  active profile at all times.

## Consequences

- A single place to audit outgoing traffic.
- Source errors are logged with their cause and shown to the user; they are never hidden.

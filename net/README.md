# Netwrd

Crate: `netwrd`.

Netwrd is a network stack written from scratch, as a library of its own. It depends only on `extras` (data folder, vault).

| Module | What it does |
| --- | --- |
| policy (`lib.rs`) | Deny, allow, allowlist and blocklist modes; HTTPS only for public requests; no redirects to other sites; private addresses refused for public names |
| `dns` | DNS over HTTPS, TLS or UDP (or the system resolver), with a cache and DNS rebinding checks |
| `firewall` | Allow and block rules per part of the app, with a log |
| `connect` | TCP with Happy Eyeballs (RFC 8305), every address checked by the policy and the firewall |
| `proxy` | SOCKS5 (with `socks5h` remote DNS) and HTTP CONNECT, local proxies only |
| `tls` | Clients against the system's root certificates and the built-in bundle (and `CASCADE_EXTRA_CA`), on the TLS in `tls13`. Servers with a PEM chain and a P-256 or RSA key. |
| `tls13` | TLS written here: 1.3 for clients and for servers with a P-256 certificate, and 1.2 for clients of older servers (forward-secret key exchange and AEAD ciphers only). X25519 and P-256, ChaCha20-Poly1305 and AES-GCM (from `extras`), RSA and ECDSA certificate chains, ALPN, key updates. No resumption |
| `client` | HTTP/1.1 client: keep-alive pool, chunked bodies, gzip/deflate, same-origin redirects, size limits |
| `http`, `server` | Bounded request parser and a keep-alive server with TLS, pipelining, connection limits and WebSocket upgrades |
| `ws` | WebSocket (RFC 6455) for clients and servers |
| `fetch`, `search`, `privacy`, `owner` | Page fetching with an encrypted cache, web search, URL clean-up and tracker lists, and which process owns a loopback connection |

Tests: `cargo test -p netwrd`.

License: BSD 3-Clause, see [LICENSE.md](../LICENSE.md).

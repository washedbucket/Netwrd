# http2.rs

An HTTP/2 client (RFC 9113) with HPACK header compression (RFC 7541). Requests on one connection are made one after another. Over TLS the protocol is agreed with ALPN; without TLS it is spoken with prior knowledge.

## Public items

### `Response`

```rust
pub struct Response
```

### `Http2`

```rust
pub struct Http2
```

### `Http2::connect`

```rust
pub async fn connect(
```

### `Http2::request`

```rust
pub async fn request(
```

# lib.rs

The protocols besides HTTP/1.1, WebSocket and SSH. Every connection goes through `net_client::connect`, so the policy and the firewall apply to all of them.

## Public items

### `BODY_LIMIT`

```rust
pub(crate) const BODY_LIMIT: usize = 256 * 1024 * 1024;
```

### `Lines`

```rust
pub struct Lines
```

A connection read line by line, which can turn into TLS part-way (STARTTLS).

### `Lines::open`

```rust
pub async fn open(host: &str, port: u16, tls: bool, destination: Destination, options: &Options) -> Result<Self>
```

### `Lines::is_tls`

```rust
pub fn is_tls(&self) -> bool
```

### `Lines::line`

```rust
pub async fn line(&mut self) -> Result<String>
```

### `Lines::exact`

```rust
pub async fn exact(&mut self, count: usize) -> Result<Vec<u8>>
```

### `Lines::send`

```rust
pub async fn send(&mut self, bytes: &[u8]) -> Result<()>
```

### `Lines::command`

```rust
pub async fn command(&mut self, command: &str) -> Result<()>
```

Sends one command. A line break inside an argument would smuggle a second command, so it is refused.

### `Lines::reply`

```rust
pub async fn reply(&mut self) -> Result<(u16, String)>
```

A numbered reply as FTP and SMTP send them, over one line or several (`250-...` up to `250 ...`).

### `Lines::expect`

```rust
pub async fn expect(&mut self, command: &str, class: u16) -> Result<String>
```

Sends `command` and requires a reply whose first digit is `class`.

### `Lines::start_tls`

```rust
pub async fn start_tls(self) -> Result<Self>
```

Turns the plain connection into TLS, after the server agreed to STARTTLS. Bytes already buffered would have arrived unprotected and could have been injected, so there may be none.

### `Lines::read_to_end`

```rust
pub async fn read_to_end(&mut self) -> Result<Vec<u8>>
```

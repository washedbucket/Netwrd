# small.rs

The one-request protocols: HTTP/0.9, Gopher (RFC 1436), Gemini, DICT (RFC 2229), WHOIS (RFC 3912), Telnet (RFC 854), TFTP (RFC 1350) and SNTP (RFC 4330).

## Public items

### `http09`

```rust
pub async fn http09(host: &str, port: u16, path: &str, to: Destination, options: &Options) -> Result<Vec<u8>>
```

HTTP/0.9: a bare `GET` answered by the body alone.

### `gopher`

```rust
pub async fn gopher(host: &str, port: u16, selector: &str, to: Destination, options: &Options) -> Result<Vec<u8>>
```

### `gemini`

```rust
pub async fn gemini(url: &str, to: Destination, options: &Options) -> Result<(String, Vec<u8>)>
```

Gemini: the status line and the body. The server's certificate is checked like any other TLS server's.

### `whois`

```rust
pub async fn whois(host: &str, query: &str, to: Destination, options: &Options) -> Result<String>
```

### `dict`

```rust
pub async fn dict(host: &str, port: u16, word: &str, to: Destination, options: &Options) -> Result<String>
```

The definitions of `word` from a DICT server.

### `telnet_filter`

```rust
pub fn telnet_filter(input: &[u8]) -> (Vec<u8>, Vec<u8>)
```

Splits what a Telnet server sent into the text and the refusals to send back: every option it asks for is declined.

### `tftp_get`

```rust
pub async fn tftp_get(host: &str, port: u16, path: &str, to: Destination) -> Result<Vec<u8>>
```

Downloads a file with TFTP in 512-byte blocks. The server answers from a port of its own choosing, which is kept.

### `ntp_time`

```rust
pub async fn ntp_time(host: &str, to: Destination) -> Result<SystemTime>
```

The time an NTP server reports.

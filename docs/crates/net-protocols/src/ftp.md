# ftp.rs

FTP (RFC 959) with passive transfers (RFC 2428), and FTPS both ways (RFC 4217): `AUTH TLS` on the usual port, or TLS from the first byte.

## Public items

### `Security`

```rust
pub enum Security
```

### `Ftp`

```rust
pub struct Ftp
```

### `Ftp::connect`

```rust
pub async fn connect(
```

### `Ftp::login`

```rust
pub async fn login(&mut self, user: &str, password: &str) -> Result<()>
```

### `Ftp::list`

```rust
pub async fn list(&mut self, path: &str) -> Result<String>
```

### `Ftp::download`

```rust
pub async fn download(&mut self, path: &str) -> Result<Vec<u8>>
```

### `Ftp::upload`

```rust
pub async fn upload(&mut self, path: &str, body: &[u8]) -> Result<()>
```

### `Ftp::quit`

```rust
pub async fn quit(mut self) -> Result<()>
```

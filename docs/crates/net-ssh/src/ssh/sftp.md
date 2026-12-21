# sftp.rs

SFTP version 3 (draft-ietf-secsh-filexfer-02), the file transfer subsystem of an SSH server: read, write, list, make and remove. Requests are sent one at a time.

## Public items

### `Sftp`

```rust
pub struct Sftp<S = tokio::io::DuplexStream>
```

### `Client::sftp`

```rust
pub async fn sftp(&self) -> Result<Sftp>
```

### `Sftp::start`

```rust
pub async fn start(stream: S) -> Result<Self>
```

Speaks SFTP over a stream already connected to an SFTP server.

### `Sftp::read`

```rust
pub async fn read(&mut self, path: &str) -> Result<Vec<u8>>
```

### `Sftp::write`

```rust
pub async fn write(&mut self, path: &str, data: &[u8]) -> Result<()>
```

### `Sftp::list`

```rust
pub async fn list(&mut self, path: &str) -> Result<Vec<String>>
```

The names in a folder, without `.` and `..`.

### `Sftp::remove`

```rust
pub async fn remove(&mut self, path: &str) -> Result<()>
```

### `Sftp::make_folder`

```rust
pub async fn make_folder(&mut self, path: &str) -> Result<()>
```

### `Sftp::remove_folder`

```rust
pub async fn remove_folder(&mut self, path: &str) -> Result<()>
```

### `Sftp::rename`

```rust
pub async fn rename(&mut self, from: &str, to: &str) -> Result<()>
```

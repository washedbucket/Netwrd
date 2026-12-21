# mail.rs

Mail: sending with SMTP (RFC 5321, AUTH PLAIN of RFC 4954), reading with POP3 (RFC 1939) and IMAP (RFC 9051). Passwords are sent only over TLS, except to this machine itself.

## Public items

### `Security`

```rust
pub enum Security
```

### `dot_stuffed`

```rust
pub fn dot_stuffed(message: &str) -> String
```

The message as SMTP's DATA command carries it: CRLF line ends, a leading dot doubled, closed by a lone dot.

### `Smtp`

```rust
pub struct Smtp
```

### `Smtp::connect`

```rust
pub async fn connect(
```

### `Smtp::login`

```rust
pub async fn login(&mut self, user: &str, password: &str) -> Result<()>
```

### `Smtp::send`

```rust
pub async fn send(&mut self, from: &str, to: &[&str], message: &str) -> Result<()>
```

`message` is the whole mail: headers, an empty line and the body.

### `Smtp::quit`

```rust
pub async fn quit(mut self) -> Result<()>
```

### `Pop3`

```rust
pub struct Pop3
```

### `Pop3::connect`

```rust
pub async fn connect(
```

### `Pop3::login`

```rust
pub async fn login(&mut self, user: &str, password: &str) -> Result<()>
```

### `Pop3::list`

```rust
pub async fn list(&mut self) -> Result<Vec<(u32, u64)>>
```

Each message's number and size.

### `Pop3::retrieve`

```rust
pub async fn retrieve(&mut self, number: u32) -> Result<String>
```

### `Pop3::delete`

```rust
pub async fn delete(&mut self, number: u32) -> Result<()>
```

### `Pop3::quit`

```rust
pub async fn quit(mut self) -> Result<()>
```

### `Answer`

```rust
pub struct Answer
```

What an IMAP command answered: the untagged lines, and the literals (`{n}` blocks) in the order they came.

### `Imap`

```rust
pub struct Imap
```

### `Imap::connect`

```rust
pub async fn connect(
```

### `Imap::command`

```rust
pub async fn command(&mut self, command: &str) -> Result<Answer>
```

Sends any IMAP command and reads up to its tagged result.

### `Imap::login`

```rust
pub async fn login(&mut self, user: &str, password: &str) -> Result<()>
```

### `Imap::select`

```rust
pub async fn select(&mut self, mailbox: &str) -> Result<u32>
```

Opens a mailbox and returns how many messages it holds.

### `Imap::fetch`

```rust
pub async fn fetch(&mut self, number: u32) -> Result<Vec<u8>>
```

The whole message, without marking it as read.

### `Imap::logout`

```rust
pub async fn logout(mut self) -> Result<()>
```

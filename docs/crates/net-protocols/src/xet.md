# xet.rs

Downloading from Hugging Face's Xet storage (<https://huggingface.co/docs/xet>): a file is rebuilt from ranges of chunks held in larger blobs ("xorbs"). Uploading is not supported.

## Public items

### `lz4_frame`

```rust
pub fn lz4_frame(input: &[u8], limit: usize) -> Result<Vec<u8>>
```

An LZ4 frame (the format Xet uses), decompressed to at most `limit` bytes. Checksums are not verified: the caller checks the length, and the data arrived over TLS.

### `chunks`

```rust
pub fn chunks(mut xorb: &[u8]) -> Result<Vec<Vec<u8>>>
```

The chunks of a downloaded piece of a xorb, in order.

### `Repository`

```rust
pub struct Repository<'a>
```

A repository on the Hub: `kind` is `models`, `datasets` or `spaces`.

### `Repository::file_id`

```rust
pub async fn file_id(&self, path: &str) -> Result<String>
```

The Xet id of a file, from the listing of the folder it is in.

### `Repository::download`

```rust
pub async fn download(&self, path: &str) -> Result<Vec<u8>>
```

The whole file.

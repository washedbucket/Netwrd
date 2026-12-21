# system.rs

The certificate authorities the operating system trusts, as DER. Windows is asked through CryptoAPI; Linux, the BSDs, macOS and Android keep theirs in files.

## Public items

### `roots`

```rust
pub fn roots() -> Vec<Vec<u8>>
```

### `roots`

```rust
pub fn roots() -> Vec<Vec<u8>>
```

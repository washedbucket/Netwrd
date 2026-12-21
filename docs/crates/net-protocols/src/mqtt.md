# mqtt.rs

MQTT 3.1.1 as a client: connect, publish (QoS 0 and 1), subscribe, receive and ping.

## Public items

### `Message`

```rust
pub struct Message
```

### `Mqtt`

```rust
pub struct Mqtt
```

### `Mqtt::connect`

```rust
pub async fn connect(
```

`credentials` is a user name and password, sent only over TLS or to this machine.

### `Mqtt::publish`

```rust
pub async fn publish(&mut self, topic: &str, payload: &[u8], confirm: bool) -> Result<()>
```

With `confirm`, waits for the broker's acknowledgement (QoS 1).

### `Mqtt::subscribe`

```rust
pub async fn subscribe(&mut self, filter: &str) -> Result<()>
```

### `Mqtt::receive`

```rust
pub async fn receive(&mut self) -> Result<Message>
```

The next published message. Call [`Mqtt::ping`] at least once a minute while nothing is sent.

### `Mqtt::ping`

```rust
pub async fn ping(&mut self) -> Result<()>
```

### `Mqtt::disconnect`

```rust
pub async fn disconnect(mut self) -> Result<()>
```

//! Part of `net`, which re-exports it.

pub(crate) use net_http::http;
pub(crate) use net_tls::stream;
pub(crate) use net_tls::tls;
pub(crate) use net_websocket::ws;
pub mod server;

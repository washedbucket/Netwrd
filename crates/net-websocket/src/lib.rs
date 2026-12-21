//! Part of `net`, which re-exports it.

pub(crate) use net_client::client;
pub(crate) use net_http::http;
pub(crate) use net_tls::stream;
pub mod ws;

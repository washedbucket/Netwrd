//! Part of `net`, which re-exports it.

pub(crate) use net_client::client;
pub(crate) use net_client::compat;
#[allow(unused_imports)]
pub(crate) use net_client::*;
pub mod fetch;

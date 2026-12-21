//! Part of `net`, which re-exports it.

pub(crate) use net_client::compat;
#[allow(unused_imports)]
pub(crate) use net_client::*;
pub(crate) use net_fetch::fetch;
pub(crate) use net_privacy::privacy;
pub mod search;

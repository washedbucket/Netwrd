//! Part of `net`, which re-exports it.

pub use net_address::address::{Destination, is_global, is_lan};
pub(crate) use net_dns::dns;
pub(crate) use net_firewall::firewall;
pub(crate) use net_proxy::proxy;
pub(crate) use net_tcp::tcp;
pub(crate) use net_tls::stream;
pub(crate) use net_tls::tls;
pub use policy::*;
pub mod client;
pub mod compat;
pub mod connect;
pub mod doh;
pub mod policy;

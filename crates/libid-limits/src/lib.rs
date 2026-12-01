//! Per-client limits shared by libID services.
//!
//! - [`window`]: fixed-window limits, `<count>/<window>` settings such as
//!   `2M/1h,15M/24h`, and the windows a moment falls in. Storage is the
//!   caller's: it reads and adds each window's units in its own transaction.
//! - [`client_ip`]: the client a proxied request came from, keyed so that one
//!   subscriber is one key.

pub mod client_ip;
pub mod window;

pub use client_ip::{
    ClientKey,
    Unattributed,
};
pub use window::{
    Window,
    WindowLimit,
    WindowLimits,
};

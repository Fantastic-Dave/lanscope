//! # lanscope-core
//!
//! The scanning engine behind LanScope, a free and open-source network scanner.
//!
//! ```no_run
//! use lanscope_core::{targets, Scanner, ScanOptions, no_events};
//! use tokio_util::sync::CancellationToken;
//!
//! # async fn demo() {
//! let ips = targets::parse_targets("192.168.1.0/24").unwrap();
//! let (hosts, summary) = Scanner::new(ScanOptions::default())
//!     .scan(ips, no_events(), CancellationToken::new())
//!     .await;
//! for h in hosts {
//!     println!("{} {:?} {:?}", h.ip, h.display_name(), h.mac);
//! }
//! println!("{} hosts up", summary.alive);
//! # }
//! ```

pub mod classify;
pub mod credentials;
pub mod dhcp;
pub mod diff;
pub mod export;
pub mod iface;
pub mod inventory;
pub mod mac;
pub mod mdns;
pub mod model;
pub mod monitor;
pub mod neighbors;
pub mod netbios;
pub mod notify;
pub mod ports;
pub mod probe;
pub mod remote;
pub mod scanner;
pub mod shares;
pub mod snmp;
pub mod targets;
pub mod update;
pub mod upnp;
#[cfg(windows)]
mod winping;
pub mod wol;
pub mod wsd;

pub use classify::DeviceKind;
pub use diff::{diff, ScanDiff};
pub use inventory::Inventory;
pub use mac::Mac;
pub use model::{FoundBy, Host, OpenPort, Summary};
pub use scanner::{no_events, EventSink, Phase, ScanEvent, ScanOptions, Scanner};
pub use tokio_util::sync::CancellationToken;

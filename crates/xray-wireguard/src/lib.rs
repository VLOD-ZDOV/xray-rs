#![forbid(unsafe_code)]

//! WireGuard client transport and an independently bounded userspace IP interface.
mod awg;
mod bridge;
mod client;
mod config;
mod io;
mod netstack;
mod ring;
pub mod server;
mod stack;
#[cfg(test)]
mod test_wire;

pub use awg::{parse_cps_template, AmneziaConfig, CpsToken, HeaderRange};
pub use client::{Client, Error, Options, TcpSlot, TcpStream, UdpSendOutcome, UdpSession};
pub use config::{Config, FlowLimits, PeerConfig};
pub use gotatun::packet::{Ip, Packet};
pub use netstack::{Netstack, NetstackPackets};
pub use server::{
    IncomingIcmpEcho, IncomingTcpStream, IncomingUdpSession, Server, ServerConfig, ServerPeerConfig,
};

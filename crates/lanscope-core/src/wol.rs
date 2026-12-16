//! Wake-on-LAN magic packets.

use crate::mac::Mac;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

/// 6 × 0xFF followed by the target MAC repeated 16 times.
pub fn magic_packet(mac: Mac) -> [u8; 102] {
    let mut p = [0xFFu8; 102];
    for i in 0..16 {
        p[6 + i * 6..12 + i * 6].copy_from_slice(&mac.0);
    }
    p
}

/// Send a magic packet to the limited broadcast address and to the directed broadcast
/// of every local IPv4 network (plus `extra`, if given). Returns how many sends succeeded.
pub fn wake(mac: Mac, extra: Option<Ipv4Addr>, port: u16) -> std::io::Result<usize> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    let packet = magic_packet(mac);

    let mut dests: Vec<Ipv4Addr> = vec![Ipv4Addr::BROADCAST];
    dests.extend(
        crate::iface::local_networks()
            .iter()
            .map(|n| n.network.broadcast()),
    );
    dests.extend(extra);
    dests.sort();
    dests.dedup();

    let mut ok = 0;
    let mut last_err = None;
    for d in dests {
        match sock.send_to(&packet, SocketAddr::from((d, port))) {
            Ok(_) => ok += 1,
            Err(e) => last_err = Some(e),
        }
    }
    match (ok, last_err) {
        (0, Some(e)) => Err(e),
        _ => Ok(ok),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_shape() {
        let mac: Mac = "01:23:45:67:89:ab".parse().unwrap();
        let p = magic_packet(mac);
        assert!(p[..6].iter().all(|b| *b == 0xFF));
        assert_eq!(&p[6..12], &mac.0);
        assert_eq!(&p[96..102], &mac.0);
    }
}

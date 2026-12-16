//! IPv4 ping on Windows through the ICMP helper API (`IcmpSendEcho`).
//!
//! Unlike raw sockets this needs no administrator rights — the same API `ping.exe`
//! uses — so non-admin users still get ICMP discovery and TTL-based OS hints.

use std::net::Ipv4Addr;
use std::time::Duration;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY,
};

const IP_SUCCESS: u32 = 0;

/// Blocking: call from `spawn_blocking`. Returns (round-trip time, TTL) on success.
pub fn ping(ip: Ipv4Addr, timeout: Duration) -> Option<(Duration, Option<u8>)> {
    let payload = [0x4Cu8; 32];
    // Reply buffer: one ICMP_ECHO_REPLY + payload + 8 bytes for an ICMP error, with room
    // to spare. u64 elements keep it pointer-aligned.
    let mut reply = [0u64; 64];
    let reply_size = std::mem::size_of_val(&reply) as u32;
    let timeout_ms = timeout.as_millis().clamp(1, u32::MAX as u128) as u32;
    let started = std::time::Instant::now();

    // SAFETY: plain Win32 calls; every pointer refers to a live local buffer of the
    // size we pass, and the handle is closed before returning.
    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let replies = IcmpSendEcho(
            handle,
            u32::from_ne_bytes(ip.octets()),
            payload.as_ptr().cast(),
            payload.len() as u16,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            reply_size,
            timeout_ms,
        );
        let result = if replies > 0 {
            let r = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
            let from_target = r.Address == u32::from_ne_bytes(ip.octets());
            (r.Status == IP_SUCCESS && from_target).then(|| {
                // RoundTripTime has 1 ms resolution; fall back to wall time for "<1 ms".
                let rtt = if r.RoundTripTime == 0 {
                    started.elapsed().min(Duration::from_millis(1))
                } else {
                    Duration::from_millis(r.RoundTripTime as u64)
                };
                (rtt, Some(r.Options.Ttl))
            })
        } else {
            None
        };
        IcmpCloseHandle(handle);
        result
    }
}

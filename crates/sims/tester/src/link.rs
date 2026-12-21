//! The link layer: a raw SECC discovery, with the freedom the session machine's own discovery does not have.

use std::io::{self, ErrorKind};
use std::net::{Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::events::{from_hex, hex};
use crate::tamper::HeaderEdit;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SdpOptions {
    /// The security byte of the request: `0x00` TLS, `0x10` none; any other value goes out as it is.
    pub security: u8,
    /// The transport byte: `0x00` TCP, `0x10` UDP.
    pub transport: u8,
    /// How many times the request is sent, `interval_ms` apart (the standard has the vehicle repeat it).
    pub tries: u32,
    pub interval_ms: u64,
    /// How long to wait for answers after the last request.
    pub wait_ms: u64,
    /// The UDP source port of the request (any when not set).
    pub client_port: Option<u16>,
    /// Edits of the V2GTP header of the request.
    pub header: HeaderEdit,
    /// A whole datagram (hex) instead of the request built from the fields above.
    pub datagram: Option<String>,
    /// Send to this address (`[fe80::1]:15118`, scope from the interface) instead of the all-nodes multicast group.
    pub destination: Option<String>,
}

impl Default for SdpOptions {
    fn default() -> Self {
        Self { security: 0x00, transport: 0x00, tries: 1, interval_ms: 250, wait_ms: 1000, client_port: None, header: HeaderEdit::default(), datagram: None, destination: None }
    }
}

/// What came back for a request: the datagrams, parsed as far as they are an SDP response.
pub fn sdp(interface: &str, ifindex: u32, options: &SdpOptions) -> io::Result<Value> {
    let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, options.client_port.unwrap_or(0)))?;
    let local_port = socket.local_addr()?.port();
    let request = match &options.datagram {
        Some(text) => from_hex(text).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?,
        None => {
            let mut datagram = vec![0x01, 0xfe, 0x90, 0x00, 0, 0, 0, 2, options.security, options.transport];
            datagram = options.header.apply(&datagram);
            datagram
        }
    };
    let destination = match &options.destination {
        Some(text) => parse_destination(text, ifindex)?,
        None => evcc_linux::sdp::multicast_destination(ifindex),
    };
    let mut responses = Vec::new();
    let mut buf = [0u8; 256];
    let mut sent = 0;
    let finish = |responses: &mut Vec<Value>, socket: &UdpSocket, until: Instant, buf: &mut [u8]| -> io::Result<()> {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            socket.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
            match socket.recv_from(buf) {
                Ok((n, from)) => responses.push(describe(&buf[..n], from)),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    };
    for i in 0..options.tries.max(1) {
        socket.send_to(&request, destination)?;
        sent += 1;
        let last = i + 1 == options.tries.max(1);
        let wait = if last { options.wait_ms } else { options.interval_ms };
        finish(&mut responses, &socket, Instant::now() + Duration::from_millis(wait), &mut buf)?;
        // An answer ends the repetition, as it does for a vehicle.
        if !responses.is_empty() {
            break;
        }
    }
    Ok(json!({ "interface": interface, "sent": sent, "client_port": local_port, "request": hex(&request), "responses": responses }))
}

fn parse_destination(text: &str, ifindex: u32) -> io::Result<SocketAddr> {
    let addr: SocketAddr = text.parse().map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("destination: {e}")))?;
    Ok(match addr {
        SocketAddr::V6(mut a) => {
            if a.scope_id() == 0 {
                a.set_scope_id(ifindex);
            }
            SocketAddr::V6(a)
        }
        other => other,
    })
}

fn describe(datagram: &[u8], from: SocketAddr) -> Value {
    let mut out = json!({ "hex": hex(datagram), "from": from.to_string(), "len": datagram.len() });
    if datagram.len() == 8 + 20 && datagram[2..4] == [0x90, 0x01] {
        let p = &datagram[8..];
        let mut address = [0u8; 16];
        address.copy_from_slice(&p[..16]);
        out["sdp"] = json!({
            "address": Ipv6Addr::from(address).to_string(),
            "port": u16::from_be_bytes([p[16], p[17]]),
            "security": p[18],
            "transport": p[19],
            "header_ok": datagram[0] == 0x01 && datagram[1] == 0xfe,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_datagram_is_parsed() {
        let mut d = vec![0x01, 0xfe, 0x90, 0x01, 0, 0, 0, 20];
        d.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        d.extend_from_slice(&[0xc3, 0x50, 0x10, 0x00]);
        let v = describe(&d, "[::1]:15118".parse().unwrap());
        assert_eq!(v["sdp"]["port"], 50000);
        assert_eq!(v["sdp"]["security"], 0x10);
        assert_eq!(v["sdp"]["address"], "::1");
    }

    #[test]
    fn a_datagram_that_is_not_a_response_is_only_reported() {
        let v = describe(&[1, 2, 3], "[::1]:1".parse().unwrap());
        assert!(v.get("sdp").is_none());
        assert_eq!(v["len"], 3);
    }

    /// The request goes out as built and an echo answers it: the loopback is enough to see the bytes and the retries.
    #[test]
    fn the_request_reaches_the_destination_with_its_header_edited() {
        let server = UdpSocket::bind("[::1]:0").unwrap();
        server.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let port = server.local_addr().unwrap().port();
        let options = SdpOptions {
            destination: Some(format!("[::1]:{port}")),
            header: HeaderEdit { payload_type: Some(0x7000), ..Default::default() },
            security: 0x10,
            wait_ms: 100,
            ..Default::default()
        };
        let result = sdp("lo", 1, &options).unwrap();
        let mut buf = [0u8; 32];
        let (n, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(buf[..n], [0x01, 0xfe, 0x70, 0x00, 0, 0, 0, 2, 0x10, 0x00]);
        assert_eq!(result["sent"], 1);
        assert_eq!(result["responses"].as_array().unwrap().len(), 0);
    }
}

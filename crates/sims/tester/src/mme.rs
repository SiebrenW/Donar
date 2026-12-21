//! Raw HomePlug management messages for SLAC at message level: what the vehicle's modem host sends and what the charger
//! answers, with the freedom the session machine of the SLAC does not have (wrong fields, wrong run id, missing messages,
//! timing). The frames pass the same interface the vehicle's own SLAC uses; the charger's own frames are reported with
//! their decoded fields.

use std::io::{self, ErrorKind};
use std::time::{Duration, Instant};

use evcc_linux::slac::PacketSocket;
use homeplug::{BROADCAST, Frame, GROUPS, HEADER_LEN, Mac, Message, RunId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::debug_json;
use crate::events::{Events, from_hex, hex};

/// One step of a script: send frames, or listen.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Step {
    Listen { listen_ms: u64 },
    Send(Send),
}

#[derive(Debug, Clone, Deserialize)]
pub struct Send {
    /// `parm_req`, `start_atten_char`, `sound`, `atten_char_rsp`, `match_req`, `validate_req`.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub num_sounds: Option<u8>,
    #[serde(default)]
    pub time_out: Option<u8>,
    #[serde(default)]
    pub cnt: Option<u8>,
    #[serde(default)]
    pub result: Option<u8>,
    #[serde(default)]
    pub timer: Option<u8>,
    /// The charger's address: `learned` (the source of its CM_SLAC_PARM.CNF) or a MAC.
    #[serde(default)]
    pub evse: Option<String>,
    /// Destination of the frame (default broadcast, or the charger for `match_req`, `atten_char_rsp`, `validate_req`).
    #[serde(default)]
    pub dst: Option<String>,
    /// Bytes of the message body (behind the 19 byte header) to overwrite: `[offset, value]`.
    #[serde(default)]
    pub patch: Vec<(usize, u8)>,
    #[serde(default = "one")]
    pub repeat: u32,
    #[serde(default)]
    pub interval_ms: u64,
}

fn one() -> u32 {
    1
}

fn parse_mac(text: &str) -> io::Result<Mac> {
    let digits: Vec<u8> = text.split([':', '-']).map(|p| u8::from_str_radix(p, 16)).collect::<Result<_, _>>().map_err(|e| io::Error::new(ErrorKind::InvalidInput, format!("mac {text}: {e}")))?;
    digits.try_into().map_err(|_| io::Error::new(ErrorKind::InvalidInput, format!("mac {text}: six bytes")))
}

fn mac_text(mac: &Mac) -> String {
    mac.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn run_id(text: &Option<String>) -> io::Result<RunId> {
    let bytes = from_hex(text.as_deref().unwrap_or("0102030405060708")).map_err(|e| io::Error::new(ErrorKind::InvalidInput, e))?;
    bytes.try_into().map_err(|_| io::Error::new(ErrorKind::InvalidInput, "run_id: 8 bytes as hex"))
}

/// Runs the steps; the result lists every frame sent and received in order.
pub fn script(interface: &str, events: &Events, steps: &[Step]) -> io::Result<Value> {
    let socket = PacketSocket::open(interface)?;
    let own = socket.mac();
    let mut evse: Option<Mac> = None;
    let mut log: Vec<Value> = Vec::new();
    let started = Instant::now();
    let mut buf = [0u8; 1600];
    let mut listen = |until: Instant, evse: &mut Option<Mac>, log: &mut Vec<Value>| -> io::Result<()> {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            let Some(n) = socket.recv(&mut buf, Some(left))? else { return Ok(()) };
            let Some(frame) = Frame::parse(&buf[..n]) else { continue };
            let message = frame.message();
            if let (Some(Message::ParmCnf { .. }), None) = (&message, &evse) {
                *evse = Some(frame.src);
            }
            let body = message.as_ref().and_then(|m| debug_json::parse(&format!("{m:#?}")).ok()).unwrap_or(Value::Null);
            let entry = json!({
                "dir": "rx", "t_ms": started.elapsed().as_millis() as u64, "mmtype": format!("{:#06x}", frame.mmtype),
                "src": mac_text(&frame.src), "dst": mac_text(&frame.dst), "message": body, "hex": hex(&buf[..n]),
            });
            events.push("mme_rx", entry.clone());
            log.push(entry);
        }
    };
    for step in steps {
        match step {
            Step::Listen { listen_ms } => listen(Instant::now() + Duration::from_millis(*listen_ms), &mut evse, &mut log)?,
            Step::Send(send) => {
                for i in 0..send.repeat.max(1) {
                    let target = |learned: &Option<Mac>| -> io::Result<Mac> {
                        match send.evse.as_deref() {
                            Some("learned") | None => learned.ok_or_else(|| io::Error::new(ErrorKind::NotFound, "no charger learned yet (no CM_SLAC_PARM.CNF)")),
                            Some(text) => parse_mac(text),
                        }
                    };
                    let (message, default_dst) = match send.kind.as_str() {
                        "parm_req" => (Message::ParmReq { run_id: run_id(&send.run_id)? }, BROADCAST),
                        "start_atten_char" => (
                            Message::StartAttenChar { num_sounds: send.num_sounds.unwrap_or(10), time_out: send.time_out.unwrap_or(6), forwarding_sta: own, run_id: run_id(&send.run_id)? },
                            BROADCAST,
                        ),
                        "sound" => (Message::MnbcSound { cnt: send.cnt.unwrap_or(0), run_id: run_id(&send.run_id)?, rnd: [0x5a; 16] }, BROADCAST),
                        "atten_char_rsp" => {
                            let e = target(&evse)?;
                            (Message::AttenCharRsp { source: own, run_id: run_id(&send.run_id)?, result: send.result.unwrap_or(0) }, e)
                        }
                        "match_req" => {
                            let e = target(&evse)?;
                            (Message::MatchReq { pev: own, evse: e, run_id: run_id(&send.run_id)? }, e)
                        }
                        "validate_req" => {
                            let e = target(&evse)?;
                            (Message::ValidateReq { timer: send.timer.unwrap_or(0), result: send.result.unwrap_or(homeplug::validate_result::READY) }, e)
                        }
                        other => return Err(io::Error::new(ErrorKind::InvalidInput, format!("unknown message type {other}"))),
                    };
                    let dst = match send.dst.as_deref() {
                        Some("broadcast") => BROADCAST,
                        Some("learned") => target(&evse)?,
                        Some(text) => parse_mac(text)?,
                        None => default_dst,
                    };
                    let mut out = [0u8; 256];
                    let n = message.write(dst, own, &mut out).map_err(|_| io::Error::other("frame buffer"))?;
                    for (offset, value) in &send.patch {
                        if let Some(byte) = out[..n].get_mut(HEADER_LEN + offset) {
                            *byte = *value;
                        }
                    }
                    socket.send(&out[..n])?;
                    let entry = json!({
                        "dir": "tx", "t_ms": started.elapsed().as_millis() as u64, "type": send.kind, "dst": mac_text(&dst), "hex": hex(&out[..n]),
                    });
                    events.push("mme_tx", entry.clone());
                    log.push(entry);
                    if send.interval_ms > 0 && i + 1 < send.repeat {
                        listen(Instant::now() + Duration::from_millis(send.interval_ms), &mut evse, &mut log)?;
                    }
                }
            }
        }
    }
    let _ = GROUPS;
    Ok(json!({ "ev_mac": mac_text(&own), "evse_mac": evse.map(|m| mac_text(&m)), "frames": log }))
}

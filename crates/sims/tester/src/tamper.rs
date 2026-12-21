//! Faults in what the vehicle sends. [`TamperStream`] wraps the connection of a session: every V2GTP frame the machine
//! writes passes through the rules of [`Tamper`], which can change its header, drop, delay, duplicate or replace it,
//! rewrite its SessionID, or let the vehicle fall silent; raw bytes can be injected between frames. Everything that
//! crosses the connection is reported as `tx_frame` and `rx_frame` events.
//!
//! The session machine does not know: after a tampered request it waits for the answer to the request it believes it
//! sent, which is what the charger's reaction is observed on.

use std::io::{self, ErrorKind, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use evcc_linux::Transport;
use serde::Deserialize;
use serde_json::json;
use v2gtp::{HEADER_LEN, Parse, parse};

use crate::edit;
use crate::events::{Events, from_hex, hex};
use crate::protocol::Protocol;

/// The longest frame the wrapper looks into; longer ones pass as they are.
const MAX_FRAME: usize = 1 << 20;
/// How long a blocked read waits before the wrapper looks at its injection queue again.
const SLICE: Duration = Duration::from_millis(20);

/// What a header edit does to the payload length field.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LengthEdit {
    Zero,
    /// Half the payload length: the receiver sees a frame that is cut short.
    Smaller,
    /// Four bytes more than there are: the receiver waits for bytes that do not come (and swallows what follows).
    Larger,
    Set(u32),
}

/// Changes to the 8 byte V2GTP header; what is not set stays as it is.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct HeaderEdit {
    pub protocol_version: Option<u8>,
    pub inverse_version: Option<u8>,
    pub payload_type: Option<u16>,
    pub payload_length: Option<LengthEdit>,
}

impl HeaderEdit {
    /// `frame` (header and payload) with the header edited.
    pub fn apply(&self, frame: &[u8]) -> Vec<u8> {
        let mut out = frame.to_vec();
        if out.len() < HEADER_LEN {
            return out;
        }
        if let Some(v) = self.protocol_version {
            out[0] = v;
        }
        if let Some(v) = self.inverse_version {
            out[1] = v;
        }
        if let Some(v) = self.payload_type {
            out[2..4].copy_from_slice(&v.to_be_bytes());
        }
        if let Some(edit) = self.payload_length {
            let actual = (out.len() - HEADER_LEN) as u32;
            let len = match edit {
                LengthEdit::Zero => 0,
                LengthEdit::Smaller => actual / 2,
                LengthEdit::Larger => actual + 4,
                LengthEdit::Set(n) => n,
            };
            out[4..8].copy_from_slice(&len.to_be_bytes());
        }
        out
    }
}

/// One entry of the SupportedAppProtocolReq of an `app_protocols` fault.
#[derive(Debug, Clone, Deserialize)]
pub struct Offer {
    pub namespace: String,
    pub major: u32,
    pub minor: u32,
    pub schema_id: u8,
    pub priority: u8,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fault {
    /// Change the V2GTP header.
    Header(HeaderEdit),
    /// Do not send it (the vehicle believes it did).
    Drop,
    /// Wait before sending it.
    Delay { ms: u64 },
    /// Send it twice.
    Duplicate,
    /// Send these bytes (hex, a whole frame with its header) instead.
    Replace { hex: String },
    /// Send these bytes (hex) as the frame's payload, behind a correct header.
    ReplacePayload { hex: String },
    /// The message with another SessionID (hex, 8 bytes): decoded, changed and encoded again.
    SessionId { hex: String },
    /// Only the first `len` bytes of the frame (header included).
    Truncate { len: usize },
    /// A SessionStopReq (Terminate, or Pause) in the same session instead: the vehicle stops for a reason of its own.
    SessionStop {
        #[serde(default)]
        pause: bool,
    },
    /// One field of the request changed (`service_id`, `payment_option`): decoded, changed and encoded again.
    Field { field: String, value: serde_json::Value },
    /// A SupportedAppProtocolReq with these offers instead (a whole new frame): another namespace, version or priority.
    AppProtocols { offers: Vec<Offer> },
    /// The `n`th frame the vehicle wrote in this session (1 is the first) instead: a valid message, in the wrong place.
    Replay { n: usize },
}

impl Fault {
    fn name(&self) -> &'static str {
        match self {
            Fault::Header(_) => "header",
            Fault::Drop => "drop",
            Fault::Delay { .. } => "delay",
            Fault::Duplicate => "duplicate",
            Fault::Replace { .. } => "replace",
            Fault::ReplacePayload { .. } => "replace_payload",
            Fault::SessionId { .. } => "session_id",
            Fault::Truncate { .. } => "truncate",
            Fault::Replay { .. } => "replay",
            Fault::AppProtocols { .. } => "app_protocols",
            Fault::Field { .. } => "field",
            Fault::SessionStop { .. } => "session_stop",
        }
    }
}

/// Which outgoing frames a rule is for.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Match {
    /// Only frames of this payload type: `0x8001` is SupportedAppProtocol and, in ISO 15118-2 and DIN, every message;
    /// in ISO 15118-20 `0x8002` is the common messages and `0x8004` the DC ones. Any frame when not set.
    pub payload_type: Option<u16>,
    /// Only the frame of this message, as the session machine names it in `msg_tx` (`ServiceSelectionReq`).
    pub message: Option<String>,
    /// Let this many matching frames pass first.
    pub skip: u32,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
pub struct Rule {
    pub fault: Fault,
    #[serde(default, rename = "match")]
    pub matching: Match,
    /// How many frames the rule is applied to; then it is gone.
    #[serde(default = "one")]
    pub times: u32,
}

struct Active {
    rule: Rule,
    skipped: u32,
    left: u32,
}

/// The shared state of the faults; the session's stream and the control channel both hold it.
pub struct Tamper {
    events: Arc<Events>,
    state: Mutex<State>,
}

struct State {
    protocol: Protocol,
    rules: Vec<Active>,
    injected: Vec<Vec<u8>>,
    silent: bool,
    silent_until: Option<Instant>,
    sent: u64,
    received: u64,
    history: Vec<Vec<u8>>,
}

/// What the stream does with an outgoing frame once the rules have been applied.
enum Out {
    Send(Vec<u8>),
    Sleep(Duration),
}

impl Tamper {
    pub fn new(events: Arc<Events>) -> Arc<Self> {
        Arc::new(Self {
            events,
            state: Mutex::new(State { protocol: Protocol::Iso20, rules: Vec::new(), injected: Vec::new(), silent: false, silent_until: None, sent: 0, received: 0, history: Vec::new() }),
        })
    }

    /// The protocol of the session, which decides how messages are decoded for the payload edits.
    pub fn set_protocol(&self, protocol: Protocol) {
        let mut s = self.state.lock().unwrap();
        s.protocol = protocol;
        s.history.clear();
    }

    pub fn add(&self, rule: Rule) {
        let left = rule.times.max(1);
        self.state.lock().unwrap().rules.push(Active { rule, skipped: 0, left });
    }

    pub fn clear(&self) {
        let mut s = self.state.lock().unwrap();
        s.rules.clear();
        s.injected.clear();
        s.silent = false;
        s.silent_until = None;
    }

    /// Raw bytes for the connection, sent when the session next looks at it (within a few tens of milliseconds while it
    /// waits for the charger; not while it is held by the test platform).
    pub fn inject(&self, bytes: Vec<u8>) {
        self.state.lock().unwrap().injected.push(bytes);
    }

    /// The vehicle sends nothing from now on (until `silence(false)`), or for `ms` milliseconds.
    pub fn silence(&self, on: bool, ms: Option<u64>) {
        let mut s = self.state.lock().unwrap();
        s.silent = on && ms.is_none();
        s.silent_until = ms.filter(|_| on).map(|ms| Instant::now() + Duration::from_millis(ms));
    }

    pub fn counts(&self) -> (u64, u64) {
        let s = self.state.lock().unwrap();
        (s.sent, s.received)
    }

    pub fn pending_rules(&self) -> usize {
        self.state.lock().unwrap().rules.len()
    }

    fn take_injected(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.state.lock().unwrap().injected)
    }

    /// What goes on the wire for one frame the machine wrote.
    fn outgoing(&self, frame: &[u8]) -> Vec<Out> {
        let payload_type = frame.get(2..4).map(|b| u16::from_be_bytes([b[0], b[1]]));
        let mut s = self.state.lock().unwrap();
        s.sent += 1;
        let number = s.sent;
        let history = s.history.clone();
        s.history.push(frame.to_vec());
        let silent = s.silent || s.silent_until.is_some_and(|t| Instant::now() < t);
        if silent {
            drop(s);
            self.events.push("tx_frame", json!({ "n": number, "payload_type": payload_type, "len": frame.len(), "sent": false, "fault": "silence" }));
            return Vec::new();
        }
        let protocol = s.protocol;
        let message = self.events.last_of("msg_tx").and_then(|e| e["msg"].as_str().map(str::to_owned));
        let mut chosen: Option<Fault> = None;
        for active in s.rules.iter_mut() {
            if active.rule.matching.payload_type.is_some_and(|t| Some(t) != payload_type) {
                continue;
            }
            if active.rule.matching.message.as_ref().is_some_and(|m| Some(m) != message.as_ref()) {
                continue;
            }
            if active.skipped < active.rule.matching.skip {
                active.skipped += 1;
                continue;
            }
            active.left -= 1;
            chosen = Some(active.rule.fault.clone());
            break;
        }
        s.rules.retain(|a| a.left > 0);
        drop(s);

        let Some(fault) = chosen else {
            self.events.push("tx_frame", json!({ "n": number, "payload_type": payload_type, "len": frame.len(), "sent": true }));
            return vec![Out::Send(frame.to_vec())];
        };
        let name = fault.name();
        let outs = match apply(&fault, protocol, frame, &history) {
            Ok(outs) => outs,
            Err(e) => {
                self.events.push("tamper_failed", json!({ "n": number, "fault": name, "error": e }));
                vec![Out::Send(frame.to_vec())]
            }
        };
        let sent: usize = outs.iter().map(|o| if let Out::Send(b) = o { b.len() } else { 0 }).sum();
        self.events.push(
            "tx_frame",
            json!({ "n": number, "payload_type": payload_type, "len": frame.len(), "sent": sent > 0, "sent_len": sent, "fault": name, "frame": hex(frame) }),
        );
        outs
    }

    fn observe_rx(&self, buffer: &mut Vec<u8>, data: &[u8]) {
        buffer.extend_from_slice(data);
        loop {
            match parse(buffer, MAX_FRAME) {
                Ok(Parse::Frame(f)) => {
                    let (payload_type, len, consumed) = (f.payload_type.0, f.payload.len(), f.consumed);
                    self.state.lock().unwrap().received += 1;
                    self.events.push("rx_frame", json!({ "payload_type": payload_type, "len": len, "header": hex(&buffer[..HEADER_LEN]) }));
                    let protocol = self.state.lock().unwrap().protocol;
                    if let Some(response) = edit::response_code(protocol, payload_type, &buffer[HEADER_LEN..consumed]) {
                        self.events.push(
                            "rx_msg",
                            json!({ "msg": response.msg, "code": response.code, "schema_id": response.schema_id, "body": response.body }),
                        );
                    }
                    buffer.drain(..consumed);
                }
                Ok(Parse::Incomplete { .. }) => return,
                Err(e) => {
                    self.events.push("rx_bad_header", json!({ "error": format!("{e:?}"), "bytes": hex(&buffer[..buffer.len().min(16)]) }));
                    buffer.clear();
                    return;
                }
            }
        }
    }
}

fn apply(fault: &Fault, protocol: Protocol, frame: &[u8], history: &[Vec<u8>]) -> Result<Vec<Out>, String> {
    Ok(match fault {
        Fault::Header(edit) => vec![Out::Send(edit.apply(frame))],
        Fault::Drop => Vec::new(),
        Fault::Delay { ms } => vec![Out::Sleep(Duration::from_millis(*ms)), Out::Send(frame.to_vec())],
        Fault::Duplicate => vec![Out::Send(frame.to_vec()), Out::Send(frame.to_vec())],
        Fault::Replace { hex } => vec![Out::Send(from_hex(hex)?)],
        Fault::ReplacePayload { hex } => {
            let payload = from_hex(hex)?;
            let mut out = frame.get(..HEADER_LEN).ok_or("a frame without a header")?.to_vec();
            out[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&payload);
            vec![Out::Send(out)]
        }
        Fault::SessionId { hex } => {
            let id: [u8; 8] = from_hex(hex)?.try_into().map_err(|_| "a SessionID is 8 bytes")?;
            let payload_type = u16::from_be_bytes([frame[2], frame[3]]);
            let payload = edit::with_session_id(protocol, payload_type, &frame[HEADER_LEN..], id)?;
            let mut out = frame[..HEADER_LEN].to_vec();
            out[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&payload);
            vec![Out::Send(out)]
        }
        Fault::Truncate { len } => vec![Out::Send(frame[..(*len).min(frame.len())].to_vec())],
        Fault::SessionStop { pause } => {
            let payload_type = u16::from_be_bytes([frame[2], frame[3]]);
            let (new_type, payload) = edit::session_stop(protocol, payload_type, &frame[HEADER_LEN..], *pause)?;
            let mut out = frame[..HEADER_LEN].to_vec();
            out[2..4].copy_from_slice(&new_type.to_be_bytes());
            out[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&payload);
            vec![Out::Send(out)]
        }
        Fault::Field { field, value } => {
            let payload_type = u16::from_be_bytes([frame[2], frame[3]]);
            let payload = edit::with_field(protocol, payload_type, &frame[HEADER_LEN..], field, value)?;
            let mut out = frame[..HEADER_LEN].to_vec();
            out[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(&payload);
            vec![Out::Send(out)]
        }
        Fault::AppProtocols { offers } => {
            let list: Vec<app_protocol::AppProtocol<'_>> = offers
                .iter()
                .map(|o| app_protocol::AppProtocol {
                    protocol_namespace: &o.namespace,
                    version_number_major: o.major,
                    version_number_minor: o.minor,
                    schema_id: o.schema_id,
                    priority: o.priority,
                })
                .collect();
            let message = app_protocol::SupportedAppProtocolReq { app_protocol: &list };
            let mut out = vec![0u8; 4096];
            let len = message.encode(&mut out[HEADER_LEN..]).map_err(|e| format!("encode: {e:?}"))?;
            v2gtp::write_header(&mut out, v2gtp::PayloadType::SAP, len).map_err(|_| "buffer")?;
            out.truncate(HEADER_LEN + len);
            vec![Out::Send(out)]
        }
        Fault::Replay { n } => {
            let earlier = n.checked_sub(1).and_then(|i| history.get(i)).ok_or("no such earlier frame")?;
            vec![Out::Send(earlier.clone())]
        }
    })
}

/// The connection of a session with the faults of a [`Tamper`] in it.
pub struct TamperStream<T: Transport> {
    inner: T,
    tamper: Arc<Tamper>,
    out: Vec<u8>,
    rx: Vec<u8>,
    timeout: Option<Duration>,
}

impl<T: Transport> TamperStream<T> {
    pub fn new(inner: T, tamper: Arc<Tamper>) -> Self {
        Self { inner, tamper, out: Vec::new(), rx: Vec::new(), timeout: None }
    }

    fn write_injected(&mut self) -> io::Result<()> {
        for bytes in self.tamper.take_injected() {
            self.tamper.events.push("tx_inject", json!({ "len": bytes.len() }));
            self.inner.write_all(&bytes)?;
        }
        self.inner.flush()
    }

    fn send_frame(&mut self, frame: Vec<u8>) -> io::Result<()> {
        self.write_injected()?;
        for out in self.tamper.outgoing(&frame) {
            match out {
                Out::Send(bytes) => self.inner.write_all(&bytes)?,
                Out::Sleep(d) => std::thread::sleep(d),
            }
        }
        self.inner.flush()
    }
}

impl<T: Transport> Write for TamperStream<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out.extend_from_slice(buf);
        loop {
            match parse(&self.out, MAX_FRAME) {
                Ok(Parse::Frame(f)) => {
                    let consumed = f.consumed;
                    let frame: Vec<u8> = self.out.drain(..consumed).collect();
                    self.send_frame(frame)?;
                }
                Ok(Parse::Incomplete { .. }) => break,
                // Not a frame: the machine does not write those; pass them on.
                Err(_) => {
                    let raw = std::mem::take(&mut self.out);
                    self.inner.write_all(&raw)?;
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<T: Transport> Read for TamperStream<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = self.timeout.map(|t| Instant::now() + t);
        loop {
            self.write_injected()?;
            let slice = deadline.map_or(SLICE, |d| d.saturating_duration_since(Instant::now()).min(SLICE)).max(Duration::from_millis(1));
            self.inner.set_read_timeout(Some(slice))?;
            match self.inner.read(buf) {
                Ok(n) => {
                    let data = buf[..n].to_vec();
                    self.tamper.observe_rx(&mut self.rx, &data);
                    return Ok(n);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl<T: Transport> Transport for TamperStream<T> {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.timeout = timeout;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    fn frame(payload_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0x01, 0xfe];
        out.extend_from_slice(&payload_type.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn header_edits_change_only_what_is_set() {
        let f = frame(0x8002, &[1, 2, 3, 4]);
        let edit = |e: HeaderEdit| e.apply(&f);
        assert_eq!(edit(HeaderEdit { protocol_version: Some(0xff), ..Default::default() })[..2], [0xff, 0xfe]);
        assert_eq!(edit(HeaderEdit { inverse_version: Some(0xff), ..Default::default() })[..2], [0x01, 0xff]);
        assert_eq!(edit(HeaderEdit { payload_type: Some(0x7001), ..Default::default() })[2..4], [0x70, 0x01]);
        let length = |l| u32::from_be_bytes(edit(HeaderEdit { payload_length: Some(l), ..Default::default() })[4..8].try_into().unwrap());
        assert_eq!(length(LengthEdit::Zero), 0);
        assert_eq!(length(LengthEdit::Smaller), 2);
        assert_eq!(length(LengthEdit::Larger), 8);
        assert_eq!(length(LengthEdit::Set(99)), 99);
        assert_eq!(edit(HeaderEdit::default()), f);
    }

    #[test]
    fn rules_parse_from_json() {
        let rule: Rule = serde_json::from_value(json!({ "fault": { "kind": "header", "payload_length": "zero" }, "match": { "payload_type": 32770, "skip": 2 }, "times": 3 })).unwrap();
        assert_eq!((rule.times, rule.matching.skip, rule.matching.payload_type), (3, 2, Some(0x8002)));
        let Fault::Header(edit) = rule.fault else { panic!() };
        assert_eq!(edit.payload_length, Some(LengthEdit::Zero));
        let set: Rule = serde_json::from_value(json!({ "fault": { "kind": "header", "payload_length": { "set": 5 } } })).unwrap();
        assert!(matches!(set.fault, Fault::Header(HeaderEdit { payload_length: Some(LengthEdit::Set(5)), .. })));
        let delay: Rule = serde_json::from_value(json!({ "fault": { "kind": "delay", "ms": 10 } })).unwrap();
        assert_eq!(delay.times, 1);
    }

    /// A connected pair: the wrapped end and a plain peer.
    fn pair(tamper: &Arc<Tamper>) -> (TamperStream<TcpStream>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        (TamperStream::new(client, tamper.clone()), peer)
    }

    fn read_all(peer: &mut TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            match peer.read(&mut buf) {
                Ok(0) => return data,
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(_) => return data,
            }
        }
    }

    #[test]
    fn a_frame_passes_unchanged_and_is_reported() {
        let events = Events::new();
        let tamper = Tamper::new(events.clone());
        let (mut stream, mut peer) = pair(&tamper);
        let f = frame(0x8002, &[9, 9]);
        // Written in two parts: the frame goes out when it is complete.
        stream.write_all(&f[..5]).unwrap();
        stream.write_all(&f[5..]).unwrap();
        assert_eq!(read_all(&mut peer), f);
        let (log, _) = events.since(0);
        assert_eq!(log.len(), 1);
        assert_eq!((log[0]["event"].as_str(), log[0]["sent"].as_bool()), (Some("tx_frame"), Some(true)));
    }

    #[test]
    fn a_rule_applies_to_the_matching_frame_after_the_skipped_ones_and_then_expires() {
        let tamper = Tamper::new(Events::new());
        tamper.add(Rule { fault: Fault::Drop, matching: Match { payload_type: Some(0x8002), message: None, skip: 1 }, times: 1 });
        let (mut stream, mut peer) = pair(&tamper);
        let sap = frame(0x8001, &[1]);
        let (a, b, c) = (frame(0x8002, &[2]), frame(0x8002, &[3]), frame(0x8002, &[4]));
        for f in [&sap, &a, &b, &c] {
            stream.write_all(f).unwrap();
        }
        let expected: Vec<u8> = [&sap, &a, &c].into_iter().flatten().copied().collect();
        assert_eq!(read_all(&mut peer), expected);
        assert_eq!(tamper.pending_rules(), 0);
    }

    #[test]
    fn replay_sends_an_earlier_frame_in_place_of_the_current_one() {
        let tamper = Tamper::new(Events::new());
        let (mut stream, mut peer) = pair(&tamper);
        let (first, second, third) = (frame(0x8002, &[1]), frame(0x8002, &[2]), frame(0x8002, &[3]));
        stream.write_all(&first).unwrap();
        stream.write_all(&second).unwrap();
        tamper.add(Rule { fault: Fault::Replay { n: 1 }, matching: Match::default(), times: 1 });
        stream.write_all(&third).unwrap();
        assert_eq!(read_all(&mut peer), [first.clone(), second, first].concat());
    }

    #[test]
    fn duplicate_replace_truncate_and_header_faults() {
        let tamper = Tamper::new(Events::new());
        let (mut stream, mut peer) = pair(&tamper);
        let f = frame(0x8004, &[1, 2, 3, 4]);
        tamper.add(Rule { fault: Fault::Duplicate, matching: Match::default(), times: 1 });
        stream.write_all(&f).unwrap();
        assert_eq!(read_all(&mut peer), [f.clone(), f.clone()].concat());
        tamper.add(Rule { fault: Fault::Truncate { len: 10 }, matching: Match::default(), times: 1 });
        stream.write_all(&f).unwrap();
        assert_eq!(read_all(&mut peer), f[..10]);
        tamper.add(Rule { fault: Fault::ReplacePayload { hex: "aabb".into() }, matching: Match::default(), times: 1 });
        stream.write_all(&f).unwrap();
        assert_eq!(read_all(&mut peer), frame(0x8004, &[0xaa, 0xbb]));
        tamper.add(Rule { fault: Fault::Header(HeaderEdit { protocol_version: Some(0xff), ..Default::default() }), matching: Match::default(), times: 1 });
        stream.write_all(&f).unwrap();
        assert_eq!(read_all(&mut peer)[..2], [0xff, 0xfe]);
    }

    #[test]
    fn silence_swallows_frames_and_injection_goes_out_while_reading() {
        let events = Events::new();
        let tamper = Tamper::new(events.clone());
        let (mut stream, mut peer) = pair(&tamper);
        tamper.silence(true, None);
        stream.write_all(&frame(0x8002, &[1])).unwrap();
        assert!(read_all(&mut peer).is_empty());
        tamper.silence(false, None);
        tamper.inject(vec![0xde, 0xad]);
        stream.set_read_timeout(Some(Duration::from_millis(60))).unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(stream.read(&mut buf).unwrap_err().kind(), ErrorKind::WouldBlock);
        assert_eq!(read_all(&mut peer), [0xde, 0xad]);
        let (log, _) = events.since(0);
        assert!(log.iter().any(|e| e["fault"] == "silence"));
    }

    #[test]
    fn what_arrives_is_reported_frame_by_frame() {
        let events = Events::new();
        let tamper = Tamper::new(events.clone());
        let (mut stream, mut peer) = pair(&tamper);
        let two = [frame(0x8001, &[1, 2]), frame(0x8002, &[3])].concat();
        peer.write_all(&two[..6]).unwrap();
        peer.write_all(&two[6..]).unwrap();
        stream.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut buf = [0u8; 64];
        let mut total = 0;
        while total < two.len() {
            total += stream.read(&mut buf).unwrap();
        }
        let (log, _) = events.since(0);
        let types: Vec<u64> = log.iter().filter(|e| e["event"] == "rx_frame").map(|e| e["payload_type"].as_u64().unwrap()).collect();
        assert_eq!(types, [0x8001, 0x8002]);
    }
}

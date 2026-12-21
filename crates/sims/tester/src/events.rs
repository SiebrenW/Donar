//! The timeline of a run: every event is a JSON object with a sequence number and the milliseconds since the tester
//! started, kept (bounded) and pushed to whoever subscribed.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::{Map, Value};

const CAPACITY: usize = 20_000;

pub struct Events {
    started: Instant,
    inner: Mutex<Inner>,
}

struct Inner {
    next: u64,
    log: VecDeque<Value>,
    subscribers: Vec<Sender<Value>>,
}

impl Events {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { started: Instant::now(), inner: Mutex::new(Inner { next: 1, log: VecDeque::new(), subscribers: Vec::new() }) })
    }

    /// The most recent event of `kind`.
    pub fn last_of(&self, kind: &str) -> Option<Value> {
        self.inner.lock().unwrap().log.iter().rev().find(|e| e["event"] == kind).cloned()
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Adds an event of `kind`; `fields` is a JSON object whose members join the event (anything else is ignored).
    pub fn push(&self, kind: &str, fields: Value) {
        let mut event = Map::new();
        event.insert("event".into(), kind.into());
        event.insert("t_ms".into(), self.elapsed_ms().into());
        if let Value::Object(fields) = fields {
            event.extend(fields);
        }
        let mut g = self.inner.lock().unwrap();
        event.insert("seq".into(), g.next.into());
        g.next += 1;
        let event = Value::Object(event);
        g.subscribers.retain(|s| s.send(event.clone()).is_ok());
        g.log.push_back(event);
        while g.log.len() > CAPACITY {
            g.log.pop_front();
        }
    }

    /// The events with a sequence number above `cursor` and the cursor to ask with next.
    pub fn since(&self, cursor: u64) -> (Vec<Value>, u64) {
        let g = self.inner.lock().unwrap();
        let events: Vec<Value> = g.log.iter().filter(|e| e["seq"].as_u64().is_some_and(|s| s > cursor)).cloned().collect();
        (events, g.next - 1)
    }

    /// Every event from now on.
    pub fn subscribe(&self) -> Receiver<Value> {
        let (tx, rx) = channel();
        self.inner.lock().unwrap().subscribers.push(tx);
        rx
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return Err("hex: an odd number of digits".into());
    }
    digits
        .chunks(2)
        .map(|pair| {
            let s = std::str::from_utf8(pair).map_err(|_| "hex: not ASCII")?;
            u8::from_str_radix(s, 16).map_err(|_| format!("hex: {s:?} is not a byte"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn events_are_numbered_and_found_by_cursor() {
        let events = Events::new();
        events.push("a", json!({ "x": 1 }));
        events.push("b", json!({}));
        let (all, cursor) = events.since(0);
        assert_eq!((all.len(), cursor), (2, 2));
        assert_eq!(all[0]["event"], "a");
        assert_eq!(all[0]["x"], 1);
        let (later, _) = events.since(1);
        assert_eq!(later.len(), 1);
        assert_eq!(later[0]["event"], "b");
    }

    #[test]
    fn subscribers_get_what_comes_after() {
        let events = Events::new();
        events.push("before", json!({}));
        let rx = events.subscribe();
        events.push("after", json!({}));
        assert_eq!(rx.try_recv().unwrap()["event"], "after");
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(from_hex("01 fE 80").unwrap(), [1, 0xfe, 0x80]);
        assert_eq!(hex(&[1, 0xfe]), "01fe");
        assert!(from_hex("abc").is_err());
        assert!(from_hex("zz").is_err());
    }
}

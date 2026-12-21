//! The session machine's log records as events.

use std::sync::Arc;

use evcc_core::log::{LogSink, Record};
use serde_json::{Value, json};

use crate::events::{Events, hex};

pub struct RecordLog {
    pub events: Arc<Events>,
}

impl LogSink for RecordLog {
    fn record(&mut self, record: &Record<'_>) {
        let (kind, fields) = describe(record);
        self.events.push(kind, fields);
    }
}

/// The event kind and fields of a record. The ones a test usually asserts on have their own kind and fields; every
/// other record is `record` with its debug text and level, so nothing the vehicle noticed is lost.
fn describe(record: &Record<'_>) -> (&'static str, Value) {
    match record {
        Record::MsgTx { msg } => ("msg_tx", json!({ "msg": format!("{msg:?}") })),
        Record::MsgRx { msg } => ("msg_rx", json!({ "msg": format!("{msg:?}") })),
        Record::StateChange { from, to } => ("state", json!({ "from": format!("{from:?}"), "to": format!("{to:?}") })),
        Record::Response { msg, code } => ("response", json!({ "protocol": "iso20", "msg": format!("{msg:?}"), "code": format!("{code:?}") })),
        Record::Iso2Response { msg, code } => ("response", json!({ "protocol": "iso2", "msg": format!("{msg:?}"), "code": format!("{code:?}") })),
        Record::DinResponse { msg, code } => ("response", json!({ "protocol": "din", "msg": format!("{msg:?}"), "code": format!("{code:?}") })),
        Record::SessionSetUp { session_id, evse_id } => ("session_set_up", json!({ "session_id": hex(session_id), "evse_id": evse_id })),
        Record::SessionResumed { session_id } => ("session_resumed", json!({ "session_id": hex(session_id) })),
        Record::Ended { reason } => ("ended", json!({ "reason": format!("{reason:?}") })),
        Record::Violation { requirement, item, value, limit } => {
            ("violation", json!({ "requirement": requirement, "item": item, "value": value.to_f64(), "limit": limit.to_f64() }))
        }
        Record::ResponseCodeNotAllowed { msg, code } => ("response_code_not_allowed", json!({ "msg": format!("{msg:?}"), "code": format!("{code:?}") })),
        Record::Ignored { state, payload_type } => ("ignored", json!({ "state": format!("{state:?}"), "payload_type": payload_type })),
        Record::DecodeFailed { state, error } => ("decode_failed", json!({ "state": format!("{state:?}"), "error": format!("{error:?}") })),
        Record::RxPayload { payload_type, payload } => ("rx_payload", json!({ "payload_type": payload_type, "len": payload.len() })),
        other => ("record", json!({ "text": format!("{other:?}"), "level": format!("{:?}", other.level()) })),
    }
}

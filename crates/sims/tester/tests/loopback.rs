//! The tester against the simulated charger on a loopback connection: whole sessions of the three protocols, a fault
//! in the middle of one, and the control channel.

use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use donar_tester::server;
use donar_tester::session::{Ctx, Target, begin};
use donar_tester::tamper::{Fault, Match, Rule};
use serde_json::{Value, json};

/// A charger that serves one connection, and the address to reach it.
fn charger() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = evse_sim::serve_one(&listener, evse_sim::Config::default());
    });
    address
}

fn settings(protocol: &str) -> evcc_sim::Settings {
    serde_json::from_value(json!({ "protocol": protocol, "stop_after": 2, "connector": "extended" })).unwrap()
}

fn wait_until_finished(ctx: &Arc<Ctx>) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while ctx.running.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the session did not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    ctx.events.since(0).0
}

fn finished(events: &[Value]) -> &Value {
    events.iter().find(|e| e["event"] == "finished").expect("a finished event")
}

fn session(protocol: &str, rules: Vec<Rule>) -> Vec<Value> {
    let ctx = Ctx::new("lo");
    for rule in rules {
        ctx.tamper.add(rule);
    }
    begin(&ctx, settings(protocol), Target::Address(charger()), true).unwrap();
    wait_until_finished(&ctx)
}

#[test]
fn a_session_of_each_protocol_runs_to_its_end() {
    for protocol in ["din70121", "iso15118-2", "iso15118-20"] {
        let events = session(protocol, Vec::new());
        assert_eq!(finished(&events)["completed"], true, "{protocol}: {events:#?}");
        assert!(events.iter().any(|e| e["event"] == "session_set_up"), "{protocol}");
        assert!(events.iter().any(|e| e["event"] == "tx_frame" && e["sent"] == true), "{protocol}");
        assert!(events.iter().any(|e| e["event"] == "rx_frame"), "{protocol}");
    }
}

/// The third frame of a session is the first request after SessionSetup (the first is the application protocol
/// handshake, the second SessionSetupReq).
fn session_id_fault() -> Rule {
    Rule { fault: Fault::SessionId { hex: "0102030405060708".into() }, matching: Match { payload_type: None, message: None, skip: 2 }, times: 1 }
}

#[test]
fn a_wrong_session_id_is_refused_by_the_charger_and_ends_the_session() {
    for protocol in ["din70121", "iso15118-2", "iso15118-20"] {
        let events = session(protocol, vec![session_id_fault()]);
        let faulted: Vec<_> = events.iter().filter(|e| e["event"] == "tx_frame" && e["fault"] == "session_id").collect();
        assert_eq!(faulted.len(), 1, "{protocol}: {events:#?}");
        assert!(events.iter().all(|e| e["event"] != "tamper_failed"), "{protocol}: {events:#?}");
        let refused = events.iter().any(|e| e["event"] == "response" && e["code"].as_str().is_some_and(|c| c.contains("UnknownSession")));
        assert!(refused, "{protocol}: {events:#?}");
        let seen = events.iter().any(|e| e["event"] == "rx_msg" && e["code"].as_str().is_some_and(|c| c.contains("UnknownSession")));
        assert!(seen, "{protocol}: the response code of the received frame: {events:#?}");
        assert_eq!(finished(&events)["completed"], false, "{protocol}");
    }
}

fn request(socket: &mut UnixStream, reader: &mut BufReader<UnixStream>, id: u32, body: Value) -> Value {
    let mut request = body;
    request["id"] = id.into();
    writeln!(socket, "{request}").unwrap();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let value: Value = serde_json::from_str(&line).unwrap();
        if value.get("id") == Some(&json!(id)) {
            return value;
        }
    }
}

#[test]
fn the_control_channel_starts_a_session_and_reports_its_end() {
    let path = std::env::temp_dir().join(format!("donar-tester-{}.sock", std::process::id()));
    let ctx = Ctx::new("lo");
    let server_path = path.clone();
    let server = std::thread::spawn(move || server::serve(&server_path, ctx));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut socket = loop {
        match UnixStream::connect(&path) {
            Ok(s) => break s,
            Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => panic!("{e}"),
        }
    };
    let mut reader = BufReader::new(socket.try_clone().unwrap());

    let hello = request(&mut socket, &mut reader, 1, json!({ "cmd": "hello" }));
    assert_eq!((hello["ok"].as_bool(), hello["version"].as_u64()), (Some(true), Some(1)));

    let unknown = request(&mut socket, &mut reader, 2, json!({ "cmd": "frobnicate" }));
    assert_eq!(unknown["ok"], false);

    let rule = json!({ "fault": { "kind": "header", "payload_length": "zero" }, "match": { "payload_type": 1 }, "times": 1 });
    let added = request(&mut socket, &mut reader, 3, json!({ "cmd": "tamper", "rule": rule }));
    assert_eq!(added["rules"], 1);
    assert_eq!(request(&mut socket, &mut reader, 4, json!({ "cmd": "clear_tamper" }))["ok"], true);

    let address = charger().to_string();
    let started = request(&mut socket, &mut reader, 5, json!({ "cmd": "start", "address": address, "free_run": true, "settings": { "protocol": "iso15118-20", "stop_after": 2 } }));
    assert_eq!(started["ok"], true, "{started}");
    let again = request(&mut socket, &mut reader, 6, json!({ "cmd": "start", "address": address }));
    assert_eq!(again["ok"], false);

    // The end is pushed as an event.
    let mut seen = Vec::new();
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0, "the channel closed; saw {seen:?}");
        let value: Value = serde_json::from_str(&line).unwrap();
        if let Some(kind) = value["event"].as_str() {
            seen.push(kind.to_string());
            if kind == "finished" {
                assert_eq!(value["completed"], true);
                break;
            }
        }
    }
    assert!(seen.contains(&"session_set_up".to_string()), "{seen:?}");

    let status = request(&mut socket, &mut reader, 7, json!({ "cmd": "status" }));
    assert!(status["tx_frames"].as_u64().unwrap() > 3);
    let events = request(&mut socket, &mut reader, 8, json!({ "cmd": "events", "cursor": 0 }));
    assert!(!events["events"].as_array().unwrap().is_empty());

    request(&mut socket, &mut reader, 9, json!({ "cmd": "shutdown" }));
    server.join().unwrap().unwrap();
}

#[test]
fn a_session_is_held_until_it_is_told_to_run() {
    let ctx = Ctx::new("lo");
    begin(&ctx, settings("iso15118-20"), Target::Address(charger()), false).unwrap();
    std::thread::sleep(Duration::from_millis(400));
    let (events, _) = ctx.events.since(0);
    assert!(ctx.running.load(std::sync::atomic::Ordering::SeqCst));
    assert!(events.iter().all(|e| e["event"] != "tx_frame"), "{events:#?}");
    sim_control::Endpoint::command(&*ctx.live().unwrap(), json!({ "cmd": "run" })).unwrap();
    let events = wait_until_finished(&ctx);
    assert_eq!(finished(&events)["completed"], true);
}

#[test]
fn an_unknown_namespace_in_the_supported_app_protocol_request_gets_no_negotiation() {
    let offer = donar_tester::tamper::Offer { namespace: "urn:example:unknown".into(), major: 1, minor: 0, schema_id: 1, priority: 1 };
    let rule = Rule { fault: Fault::AppProtocols { offers: vec![offer] }, matching: Match { payload_type: None, message: None, skip: 0 }, times: 1 };
    for protocol in ["din70121", "iso15118-2", "iso15118-20"] {
        let events = session(protocol, vec![rule.clone()]);
        let answer = events.iter().find(|e| e["event"] == "rx_msg" && e["msg"] == "SupportedAppProtocolRes");
        assert!(answer.is_some_and(|e| e["code"].as_str().is_some_and(|c| c.contains("NoNegotiation"))), "{protocol}: {events:#?}");
    }
}

#[test]
fn the_fields_of_every_response_are_reported() {
    for protocol in ["din70121", "iso15118-2", "iso15118-20"] {
        let events = session(protocol, Vec::new());
        let discovery = events.iter().find(|e| e["event"] == "rx_msg" && e["msg"] == "ServiceDiscoveryRes");
        let body = discovery.map(|e| &e["body"]);
        assert!(body.is_some_and(|b| b.is_object() && b.get("response_code").is_some()), "{protocol}: {events:#?}");
    }
}

#[test]
fn a_field_of_a_request_can_be_changed() {
    let cases = [
        ("din70121", "ServicePaymentSelectionReq", "payment_option", json!("Contract")),
        ("iso15118-2", "ServicePaymentSelectionReq", "payment_option", json!("Contract")),
        ("din70121", "ServicePaymentSelectionReq", "service_id", json!(77)),
        ("iso15118-2", "ServicePaymentSelectionReq", "service_id", json!(77)),
        ("iso15118-2", "ServicePaymentSelectionReq", "extra_service_id", json!(77)),
        ("din70121", "ServicePaymentSelectionReq", "extra_service_id", json!(77)),
        ("iso15118-20", "ServiceSelectionReq", "service_id", json!(77)),
        ("din70121", "ChargeParameterDiscoveryReq", "requested_energy_transfer", json!("AcSinglePhaseCore")),
        ("iso15118-2", "ChargeParameterDiscoveryReq", "requested_energy_transfer", json!("AcSinglePhaseCore")),
        ("din70121", "ChargeParameterDiscoveryReq", "ev_maximum_current", json!(-100)),
        ("iso15118-2", "ChargeParameterDiscoveryReq", "ev_maximum_current", json!(-100)),
        ("din70121", "PowerDeliveryReq", "ev_error_code", json!("FailedRessTemperatureInhibit")),
        ("din70121", "CableCheckReq", "ev_error_code", json!("FailedEvShiftPosition")),
        ("iso15118-2", "CableCheckReq", "ev_error_code", json!("NoData")),
        ("iso15118-2", "PowerDeliveryReq", "ev_error_code", json!("FailedChargingSystemIncompatibility")),
    ];
    for (protocol, message, field, value) in cases {
        let matching = Match { payload_type: None, message: Some(message.into()), skip: 0 };
        let rule = Rule { fault: Fault::Field { field: field.into(), value }, matching, times: 1 };
        let events = session(protocol, vec![rule]);
        assert!(events.iter().any(|e| e["event"] == "tx_frame" && e["fault"] == "field"), "{protocol} {field}: {events:#?}");
        assert!(events.iter().all(|e| e["event"] != "tamper_failed"), "{protocol} {field}: {events:#?}");
    }
}

#[test]
fn a_session_stop_request_can_take_the_place_of_any_request() {
    for protocol in ["din70121", "iso15118-2", "iso15118-20"] {
        let matching = Match { payload_type: None, message: None, skip: 2 };
        let events = session(protocol, vec![Rule { fault: Fault::SessionStop { pause: false }, matching, times: 1 }]);
        assert!(events.iter().any(|e| e["event"] == "tx_frame" && e["fault"] == "session_stop"), "{protocol}: {events:#?}");
        assert!(events.iter().all(|e| e["event"] != "tamper_failed"), "{protocol}: {events:#?}");
        let stopped = events.iter().any(|e| e["event"] == "rx_msg" && e["msg"] == "SessionStopRes");
        assert!(stopped, "{protocol}: the charger answers the SessionStopReq: {events:#?}");
    }
}

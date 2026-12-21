//! The control channel: a Unix socket speaking JSON lines. A request is `{"id": N, "cmd": "...", ...}` and gets
//! `{"id": N, "ok": true, ...}` or `{"id": N, "ok": false, "error": "..."}`; events (see [`crate::events`]) are pushed on
//! the same connection as `{"event": "...", ...}` lines. One client at a time.
//!
//! | cmd | what |
//! |---|---|
//! | `hello` | the version and the protocols |
//! | `start` | `settings` (an `evcc-sim` settings object), `address` (`[fe80::1]:50000`, to skip the discovery), `free_run` |
//! | `live` | `command`: a command of the live state: `advance`, `run`, `stop`, `event`, `pilot`, `limits`, `measure` |
//! | `tamper` | `rule`: a [`crate::tamper::Rule`]; `clear_tamper` removes all rules |
//! | `inject` | `hex`: raw bytes for the connection |
//! | `silence` | `on`, optionally `ms` |
//! | `sdp` | the options of [`crate::link::SdpOptions`]: a raw discovery; its result lists what came back |
//! | `status` | the live state and the counters |
//! | `events` | `cursor`: the events since then (also pushed) |
//! | `shutdown` | stop the tester |

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sim_control::Endpoint;

use crate::events::from_hex;
use crate::link::{SdpOptions, sdp};
use crate::mme;
use crate::session::{Ctx, Target, begin};
use crate::tamper::Rule;

pub const VERSION: u32 = 1;

/// Serves clients one after the other until one says `shutdown`.
pub fn serve(path: &Path, ctx: Arc<Ctx>) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    for stream in listener.incoming() {
        if client(stream?, &ctx)? {
            break;
        }
    }
    if let Some(live) = ctx.live() {
        live.close();
    }
    let _ = std::fs::remove_file(path);
    Ok(())
}

/// One client; true when it asked for a shutdown.
fn client(stream: UnixStream, ctx: &Arc<Ctx>) -> std::io::Result<bool> {
    let writer = Arc::new(Mutex::new(stream.try_clone()?));
    let events = ctx.events.subscribe();
    let pushed = writer.clone();
    std::thread::spawn(move || {
        for event in events {
            if write_line(&pushed, &event).is_err() {
                break;
            }
        }
    });
    let mut shutdown = false;
    for line in BufReader::new(stream).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(request) => {
                let id = request.get("id").cloned().unwrap_or(Value::Null);
                shutdown = request.get("cmd").and_then(Value::as_str) == Some("shutdown");
                let mut reply = match command(ctx, &request) {
                    Ok(Value::Object(fields)) => Value::Object(fields),
                    Ok(_) => json!({}),
                    Err(error) => json!({ "ok": false, "error": error }),
                };
                if reply.get("ok").is_none() {
                    reply["ok"] = true.into();
                }
                reply["id"] = id;
                reply
            }
            Err(e) => json!({ "ok": false, "error": format!("not JSON: {e}") }),
        };
        write_line(&writer, &reply)?;
        if shutdown {
            return Ok(true);
        }
    }
    Ok(false)
}

fn write_line(writer: &Mutex<UnixStream>, value: &Value) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(value).map_err(std::io::Error::other)?;
    line.push(b'\n');
    writer.lock().unwrap().write_all(&line)
}

fn field<T: serde::de::DeserializeOwned>(request: &Value, name: &str) -> Result<T, String> {
    serde_json::from_value(request.get(name).cloned().ok_or_else(|| format!("{name}: missing"))?).map_err(|e| format!("{name}: {e}"))
}

fn command(ctx: &Arc<Ctx>, request: &Value) -> Result<Value, String> {
    let cmd = request.get("cmd").and_then(Value::as_str).ok_or("cmd: missing")?;
    match cmd {
        "hello" => Ok(json!({ "version": VERSION, "protocols": ["din", "iso2", "iso20"], "interface": ctx.interface })),
        "start" => {
            let settings = match request.get("settings") {
                Some(s) => serde_json::from_value(s.clone()).map_err(|e| format!("settings: {e}"))?,
                None => evcc_sim::Settings::default(),
            };
            let target = match request.get("address").and_then(Value::as_str) {
                Some(text) => Target::Address(text.parse().map_err(|e| format!("address: {e}"))?),
                None => Target::Discover,
            };
            let free_run = request.get("free_run").and_then(Value::as_bool).unwrap_or(false);
            begin(ctx, settings, target, free_run)?;
            Ok(json!({}))
        }
        "live" => {
            let live = ctx.live().ok_or("no session was started")?;
            live.command(request.get("command").cloned().ok_or("command: missing")?)?;
            Ok(json!({}))
        }
        "tamper" => {
            let rule: Rule = field(request, "rule")?;
            ctx.tamper.add(rule);
            Ok(json!({ "rules": ctx.tamper.pending_rules() }))
        }
        "clear_tamper" => {
            ctx.tamper.clear();
            Ok(json!({}))
        }
        "inject" => {
            let hex: String = field(request, "hex")?;
            ctx.tamper.inject(from_hex(&hex)?);
            Ok(json!({}))
        }
        "silence" => {
            let on = request.get("on").and_then(Value::as_bool).unwrap_or(true);
            ctx.tamper.silence(on, request.get("ms").and_then(Value::as_u64));
            Ok(json!({}))
        }
        "sdp" => {
            let options: SdpOptions = match request.get("options") {
                Some(o) => serde_json::from_value(o.clone()).map_err(|e| format!("options: {e}"))?,
                None => SdpOptions::default(),
            };
            let ifindex = evcc_linux::sdp::interface_index(&ctx.interface).map_err(|e| format!("{}: {e}", ctx.interface))?;
            let result = sdp(&ctx.interface, ifindex, &options).map_err(|e| e.to_string())?;
            Ok(result)
        }
        "mme" => {
            let steps: Vec<mme::Step> = serde_json::from_value(request.get("steps").cloned().unwrap_or_default()).map_err(|e| format!("steps: {e}"))?;
            mme::script(&ctx.interface, &ctx.events, &steps).map_err(|e| e.to_string())
        }
        "status" => {
            let (sent, received) = ctx.tamper.counts();
            Ok(json!({
                "running": ctx.running.load(Ordering::SeqCst),
                "live": ctx.live().map(|l| l.snapshot()),
                "tx_frames": sent,
                "rx_frames": received,
                "rules": ctx.tamper.pending_rules(),
            }))
        }
        "events" => {
            let cursor = request.get("cursor").and_then(Value::as_u64).unwrap_or(0);
            let (events, cursor) = ctx.events.since(cursor);
            Ok(json!({ "events": events, "cursor": cursor }))
        }
        "shutdown" => Ok(json!({})),
        other => Err(format!("unknown command {other}")),
    }
}

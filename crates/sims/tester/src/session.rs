//! The session layer: a vehicle session over a connection with the faults of the tamper layer in it, held and advanced
//! through the live state `evcc-sim` also uses for its web page.

use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use evcc_core::sdp::Outcome as SdpOutcome;
use evcc_core::session::EndReason;
use evcc_linux::{Outcome, Transport, sdp, tls};
use evcc_sim::{Behaviour, EvLive, LiveLog, PilotHost, Protocol as SimProtocol, SessionConfig, Settings, run_car_pilot};
use serde_json::json;
use v2gtp::sdp::Security;

use crate::events::Events;
use crate::protocol::Protocol;
use crate::record::RecordLog;
use crate::tamper::{Tamper, TamperStream};

/// What the control channel and the session thread share.
pub struct Ctx {
    pub interface: String,
    pub events: Arc<Events>,
    pub tamper: Arc<Tamper>,
    pub live: Mutex<Option<Arc<EvLive>>>,
    pub running: AtomicBool,
    pub thread: Mutex<Option<JoinHandle<()>>>,
    /// The charger the last raw discovery found.
    pub discovered: Mutex<Option<SocketAddr>>,
}

impl Ctx {
    pub fn new(interface: &str) -> Arc<Self> {
        let events = Events::new();
        Arc::new(Self {
            interface: interface.into(),
            tamper: Tamper::new(events.clone()),
            events,
            live: Mutex::new(None),
            running: AtomicBool::new(false),
            thread: Mutex::new(None),
            discovered: Mutex::new(None),
        })
    }

    pub fn live(&self) -> Option<Arc<EvLive>> {
        self.live.lock().unwrap().clone()
    }
}

/// How a session finds the charger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// SECC discovery, as the standards have it.
    Discover,
    /// Connect to this address and skip the discovery.
    Address(SocketAddr),
}

/// Starts a session on its own thread. It is held before its first message unless `free_run`.
pub fn begin(ctx: &Arc<Ctx>, settings: Settings, target: Target, free_run: bool) -> Result<(), String> {
    if ctx.running.swap(true, Ordering::SeqCst) {
        return Err("a session is already running".into());
    }
    let live = EvLive::new(settings.limits, settings.start_soc, settings.time_scale, settings.stop_at_target_soc);
    live.set_authorization_after_service(settings.protocol != SimProtocol::Iso20);
    if free_run {
        let _ = sim_control::Endpoint::command(&*live, json!({ "cmd": "run" }));
    }
    *ctx.live.lock().unwrap() = Some(live.clone());
    ctx.tamper.set_protocol(match settings.protocol {
        SimProtocol::Iso20 => Protocol::Iso20,
        SimProtocol::Din => Protocol::Din,
        SimProtocol::Iso2 => Protocol::Iso2,
    });
    let thread_ctx = ctx.clone();
    let handle = std::thread::spawn(move || {
        thread_ctx.events.push("started", json!({ "protocol": format!("{:?}", settings.protocol), "tls": settings.tls.is_some(), "slac": settings.slac }));
        match run(&thread_ctx, &settings, &target, &live) {
            Ok(outcome) => thread_ctx.events.push("finished", json!({ "outcome": format!("{outcome:?}"), "completed": outcome == Outcome::Ended(EndReason::Completed) })),
            Err(e) => thread_ctx.events.push("finished", json!({ "error": e.to_string(), "completed": false })),
        }
        live.close();
        thread_ctx.running.store(false, Ordering::SeqCst);
    });
    *ctx.thread.lock().unwrap() = Some(handle);
    Ok(())
}

fn run(ctx: &Arc<Ctx>, settings: &Settings, target: &Target, live: &Arc<EvLive>) -> io::Result<Outcome> {
    // Plugged in: the pilot is at B before anything else happens.
    if let Some(dir) = &settings.control_pilot_wire {
        evcc_linux::pilot::Wire::new(dir)?.set_ev(control_pilot::State::B)?;
    }
    let ifindex = sdp::interface_index(&ctx.interface)?;
    if settings.slac {
        match run_slac(ctx, settings)? {
            evcc_core::slac::Outcome::Matched { .. } => ctx.events.push("slac", json!({ "outcome": "matched" })),
            other => {
                ctx.events.push("slac", json!({ "outcome": format!("{other:?}") }));
                return Err(io::Error::other(format!("slac: {other:?}")));
            }
        }
    }
    let mut outcome = attempt(ctx, ifindex, settings, target, None, settings.pause_after, live)?;
    // A paused session is resumed on a new connection; the data link stays up.
    while let (Outcome::Ended(EndReason::Paused(resume)), Some(ms)) = (outcome, settings.resume_after_ms) {
        ctx.events.push("paused", json!({ "session_id": crate::events::hex(&resume.session_id), "resume_in_ms": ms }));
        std::thread::sleep(std::time::Duration::from_millis(ms.into()));
        if let Some(dir) = &settings.control_pilot_wire {
            // The link resumes with the key of the paused session, there is no new match: the charger wakes the vehicle with
            // 5 % again (B1 to B2) and the vehicle reconnects.
            let file = std::path::Path::new(dir).join("evse");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
            while std::fs::read_to_string(&file).map(|text| text.trim() != "5").unwrap_or(true) {
                if std::time::Instant::now() > deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "the charger did not offer 5 % again after the pause"));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            ctx.events.push("wake", json!({ "pilot": "5" }));
        }
        outcome = attempt(ctx, ifindex, settings, target, Some(resume), None, live)?;
    }
    Ok(outcome)
}

fn connect(ctx: &Ctx, ifindex: u32, settings: &Settings, target: &Target) -> io::Result<TcpStream> {
    match target {
        Target::Address(address) => {
            let stream = TcpStream::connect(address)?;
            ctx.events.push("connected", json!({ "address": address.to_string(), "discovery": false }));
            Ok(stream)
        }
        Target::Discover => {
            let security = if settings.tls.is_some() { Security::Tls } else { Security::NoTls };
            let socket = sdp::socket()?;
            let found = sdp::discover(&socket, sdp::multicast_destination(ifindex), evcc_core::sdp::Config::new(security))?;
            let SdpOutcome::Found(response) = found else {
                ctx.events.push("sdp", json!({ "found": false }));
                return Err(io::Error::new(io::ErrorKind::NotFound, "sdp: no charger found"));
            };
            let address = sdp::address(&response, ifindex);
            ctx.events.push("sdp", json!({ "found": true, "address": address.to_string() }));
            let stream = sdp::connect(&response, ifindex)?;
            ctx.events.push("connected", json!({ "address": address.to_string(), "discovery": true }));
            Ok(stream)
        }
    }
}

fn attempt(
    ctx: &Arc<Ctx>,
    ifindex: u32,
    settings: &Settings,
    target: &Target,
    resume: Option<evcc_core::session::Resume>,
    pause_after: Option<u32>,
    live: &Arc<EvLive>,
) -> io::Result<Outcome> {
    let tcp = connect(ctx, ifindex, settings, target)?;
    match &settings.tls {
        None => run_on(ctx, TamperStream::new(tcp, ctx.tamper.clone()), false, settings, resume, pause_after, live),
        Some(t) => {
            let (chain, key, trust) = (std::fs::read(&t.chain)?, std::fs::read(&t.key)?, std::fs::read(&t.trust)?);
            let mut credentials = tls::Credentials::new(&chain, &key, &trust);
            if let Some(password) = &t.key_password {
                credentials = credentials.key_password(password.as_bytes());
            }
            if t.backwards_compatible {
                credentials = credentials.backwards_compatible();
            }
            credentials = credentials.versions(t.versions.into());
            if t.disclose_secrets {
                credentials = credentials.disclose_secrets(tls::Disclosure::on_interface(ifindex)?);
            }
            let context = tls::client_context(&credentials).map_err(io::Error::other)?;
            let stream = tls::connect(&context, tcp)?;
            ctx.events.push("tls", json!({ "version": stream.ssl().version_str(), "cipher": stream.ssl().current_cipher().map(|c| c.name()) }));
            run_on(ctx, TamperStream::new(stream, ctx.tamper.clone()), true, settings, resume, pause_after, live)
        }
    }
}

/// The session on an established connection (what the tests of this crate run on a loopback connection).
pub fn run_on<S: Transport>(
    ctx: &Arc<Ctx>,
    mut stream: TamperStream<S>,
    secured: bool,
    settings: &Settings,
    resume: Option<evcc_core::session::Resume>,
    pause_after: Option<u32>,
    live: &Arc<EvLive>,
) -> io::Result<Outcome> {
    let config = match settings.protocol {
        SimProtocol::Iso20 => SessionConfig::Iso20(evcc_core::session::Config { resume, ..settings.session() }),
        SimProtocol::Din => SessionConfig::Din(settings.din_session(), settings.din.mac_address),
        SimProtocol::Iso2 => SessionConfig::Iso2(evcc_core::iso2::Config { resume, ..settings.iso2_session() }, settings.iso2.mac_address),
    };
    let contract: Option<Arc<dyn evcc_core::ev::Contract>> = match &settings.pnc {
        Some(c) => {
            let (chain, key) = (std::fs::read(&c.chain)?, std::fs::read(&c.key)?);
            let loaded = evcc_linux::pnc::PemContract::new(&chain, &key, c.key_password.as_deref().map(str::as_bytes)).map_err(io::Error::other)?;
            Some(Arc::new(loaded))
        }
        None => None,
    };
    let behaviour = Behaviour {
        connector: settings.connector.into(),
        stop_after: settings.stop_after(),
        renegotiate_after: settings.renegotiate_after,
        renegotiate_schedule_after: settings.renegotiate_schedule_after,
        stop_when_rescheduled: settings.stop_when_rescheduled,
        pause_after,
    };
    let pilot = match &settings.control_pilot_wire {
        Some(dir) => Some(PilotHost { wire: evcc_linux::pilot::Wire::new(dir)?, emergency_after: settings.pilot_emergency_after }),
        None => None,
    };
    let log = LiveLog { inner: RecordLog { events: ctx.events.clone() }, live: Some(live.clone()) };
    run_car_pilot(&mut stream, secured, config, behaviour, log, Some(live.clone()), settings.limits, contract, pilot, None)
}

#[cfg(target_os = "linux")]
fn run_slac(ctx: &Ctx, settings: &Settings) -> io::Result<evcc_core::slac::Outcome> {
    let socket = evcc_linux::slac::PacketSocket::open(&ctx.interface)?;
    if settings.qca_modem {
        let mut modem = evcc_linux::slac::QcaModem::open(&ctx.interface)?;
        slac_with(&socket, settings, &mut modem)
    } else {
        slac_with(&socket, settings, &mut evcc_linux::slac::NoModem)
    }
}

#[cfg(target_os = "linux")]
fn slac_with(socket: &evcc_linux::slac::PacketSocket, settings: &Settings, modem: &mut impl evcc_linux::slac::Modem) -> io::Result<evcc_core::slac::Outcome> {
    let run_id = std::array::from_fn(|i| (std::process::id() as u8).wrapping_add((i as u8).wrapping_mul(37)));
    let wire = match &settings.control_pilot_wire {
        Some(dir) => Some(evcc_linux::pilot::Wire::new(dir)?.source()),
        None => None,
    };
    let config = evcc_core::slac::Config { pilot_gate: wire.is_some(), ..settings.slac_config() };
    let mut pilot = evcc_sim::SimPilot { toggles: settings.control_pilot_file.as_ref().map(Into::into), wire };
    loop {
        match evcc_linux::slac::run_with_pilot(socket, config, run_id, modem, &mut pilot)? {
            // The charger restarts the connection through E or F: start over when 5 % is back.
            evcc_core::slac::Outcome::Aborted(_) => continue,
            outcome => return Ok(outcome),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_slac(_ctx: &Ctx, _settings: &Settings) -> io::Result<evcc_core::slac::Outcome> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "SLAC needs Linux"))
}

//! `donar-tester`: a vehicle for conformance tests of a charger, driven over a control channel.
//!
//! Three layers, each reachable on its own:
//! - **session**: a session of one of the three protocols, held and advanced by phase, with the vehicle's limits and
//!   its pilot ([`session`]);
//! - **message**: faults in what the vehicle sends: V2GTP header edits, drop, delay, duplicate, replace, a wrong
//!   SessionID, silence, injected bytes ([`tamper`], [`edit`]);
//! - **link**: a raw SECC discovery ([`link`]).
//!
//! Everything that happens is an event ([`events`]); [`server`] is the JSON lines protocol that exposes it.

pub mod edit;
pub mod debug_json;
pub mod events;
pub mod link;
pub mod mme;
pub mod protocol;
pub mod record;
pub mod server;
pub mod session;
pub mod tamper;

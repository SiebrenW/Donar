//! `donar-tester --interface IF --socket PATH`: the vehicle of the conformance tests, controlled over a Unix socket
//! (see [`donar_tester::server`] for the protocol).

use std::path::PathBuf;
use std::process::ExitCode;

use donar_tester::{server, session::Ctx};

const USAGE: &str = "usage: donar-tester --interface IF --socket PATH";

fn main() -> ExitCode {
    let (mut interface, mut socket) = (None, None);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--interface" => interface = args.next(),
            "--socket" => socket = args.next().map(PathBuf::from),
            other => {
                eprintln!("donar-tester: unknown argument {other}\n{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(interface), Some(socket)) = (interface, socket) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let ctx = Ctx::new(&interface);
    match server::serve(&socket, ctx) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("donar-tester: {e}");
            ExitCode::FAILURE
        }
    }
}

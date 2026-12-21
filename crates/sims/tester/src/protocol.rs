use serde::Deserialize;

/// The high level protocol of the session, which decides how a message is decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Din,
    Iso2,
    Iso20,
}

impl From<evcc_sim::Protocol> for Protocol {
    fn from(p: evcc_sim::Protocol) -> Self {
        match p {
            evcc_sim::Protocol::Din => Protocol::Din,
            evcc_sim::Protocol::Iso2 => Protocol::Iso2,
            evcc_sim::Protocol::Iso20 => Protocol::Iso20,
        }
    }
}

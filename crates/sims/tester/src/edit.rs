//! Edits of an encoded V2G message: decode it with the protocol's codec, change a field, encode it again.

use exi::Arena;

use crate::protocol::Protocol;

const SAP: u16 = 0x8001;
const MAINSTREAM: u16 = 0x8002;
const DC_MAINSTREAM: u16 = 0x8004;

/// The payload with `session_id` in its header. The SessionID is 8 bytes in every protocol.
pub fn with_session_id(protocol: Protocol, payload_type: u16, payload: &[u8], session_id: [u8; 8]) -> Result<Vec<u8>, String> {
    let mut work = vec![0u8; 32 * 1024];
    let mut out = vec![0u8; 16 * 1024];
    let n = {
        let arena = Arena::new(&mut work);
        match protocol {
            Protocol::Din => {
                let mut message = din70121::def::V2gMessage::decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
                message.header.session_id = &session_id;
                message.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?
            }
            Protocol::Iso2 => {
                let mut message = iso15118_2::def::V2gMessage::decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
                message.header.session_id = &session_id;
                message.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?
            }
            Protocol::Iso20 => iso20_with_session_id(payload_type, payload, session_id, &arena, &mut out)?,
        }
    };
    out.truncate(n);
    Ok(out)
}

macro_rules! rewrite {
    ($message:expr, $variants:tt, $id:expr, $out:expr) => {
        rewrite!(@arms $message, $id, $out, $variants)
    };
    (@arms $message:expr, $id:expr, $out:expr, [$($variant:ident),* $(,)?]) => {
        match $message {
            $(Message::$variant(mut m) => {
                m.header.session_id = $id;
                m.encode($out).map_err(|e| format!("encode: {e:?}"))
            })*
        }
    };
}

macro_rules! codes {
    ($message:expr, $choice:ident, [$($variant:ident),* $(,)?]) => {
        match $message {
            $($choice::$variant(r) => Some(Response {
                msg: stringify!($variant),
                code: format!("{:?}", r.response_code),
                schema_id: None,
                body: crate::debug_json::parse(&format!("{:#?}", r)).ok(),
            }),)*
            _ => None,
        }
    };
}

fn iso20_with_session_id(payload_type: u16, payload: &[u8], session_id: [u8; 8], arena: &Arena<'_>, out: &mut [u8]) -> Result<usize, String> {
    match payload_type {
        DC_MAINSTREAM => {
            use iso15118_20::dc::{Message, decode};
            let message = decode(payload, arena).map_err(|e| format!("decode: {e:?}"))?;
            rewrite!(
                message,
                [
                    DcCableCheckReq,
                    DcCableCheckRes,
                    DcChargeLoopReq,
                    DcChargeLoopRes,
                    DcChargeParameterDiscoveryReq,
                    DcChargeParameterDiscoveryRes,
                    DcPreChargeReq,
                    DcPreChargeRes,
                    DcWeldingDetectionReq,
                    DcWeldingDetectionRes
                ],
                session_id,
                out
            )
        }
        MAINSTREAM => {
            use iso15118_20::common::{Message, decode};
            let message = decode(payload, arena).map_err(|e| format!("decode: {e:?}"))?;
            rewrite!(
                message,
                [
                    AuthorizationReq,
                    AuthorizationRes,
                    AuthorizationSetupReq,
                    AuthorizationSetupRes,
                    CertificateInstallationReq,
                    CertificateInstallationRes,
                    MeteringConfirmationReq,
                    MeteringConfirmationRes,
                    PowerDeliveryReq,
                    PowerDeliveryRes,
                    ScheduleExchangeReq,
                    ScheduleExchangeRes,
                    ServiceDetailReq,
                    ServiceDetailRes,
                    ServiceDiscoveryReq,
                    ServiceDiscoveryRes,
                    ServiceSelectionReq,
                    ServiceSelectionRes,
                    SessionSetupReq,
                    SessionSetupRes,
                    SessionStopReq,
                    SessionStopRes,
                    VehicleCheckInReq,
                    VehicleCheckInRes,
                    VehicleCheckOutReq,
                    VehicleCheckOutRes
                ],
                session_id,
                out
            )
        }
        SAP => Err("the SupportedAppProtocol messages carry no SessionID".into()),
        other => Err(format!("no SessionID edit for payload type {other:#06x}")),
    }
}

/// A response of the charger, decoded: its name, response code and, for the three message sets, its fields as JSON.
pub struct Response {
    pub msg: &'static str,
    pub code: String,
    pub schema_id: Option<u8>,
    pub body: Option<serde_json::Value>,
}

/// The name and the response code of a response, as the charger sent it, whatever the vehicle's state makes of it.
pub fn response_code(protocol: Protocol, payload_type: u16, payload: &[u8]) -> Option<Response> {
    let mut work = vec![0u8; 32 * 1024];
    let arena = Arena::new(&mut work);
    if payload_type == SAP
        && let Ok(app_protocol::Message::SupportedAppProtocolRes(res)) = app_protocol::decode(payload, &arena)
    {
        return Some(Response { msg: "SupportedAppProtocolRes", code: format!("{:?}", res.response_code), schema_id: res.schema_id, body: None });
    }
    match protocol {
        Protocol::Din => {
            use din70121::def::BodyElementChoice as B;
            let message = din70121::def::V2gMessage::decode(payload, &arena).ok()?;
            codes!(
                message.body.body_element?,
                B,
                [
                    SessionSetupRes,
                    ServiceDiscoveryRes,
                    ServicePaymentSelectionRes,
                    ContractAuthenticationRes,
                    ChargeParameterDiscoveryRes,
                    CableCheckRes,
                    PreChargeRes,
                    PowerDeliveryRes,
                    CurrentDemandRes,
                    WeldingDetectionRes,
                    SessionStopRes
                ]
            )
        }
        Protocol::Iso2 => {
            use iso15118_2::body::BodyElementChoice as B;
            let message = iso15118_2::def::V2gMessage::decode(payload, &arena).ok()?;
            codes!(
                message.body.body_element?,
                B,
                [
                    SessionSetupRes,
                    ServiceDiscoveryRes,
                    ServiceDetailRes,
                    PaymentServiceSelectionRes,
                    PaymentDetailsRes,
                    AuthorizationRes,
                    ChargeParameterDiscoveryRes,
                    CableCheckRes,
                    PreChargeRes,
                    PowerDeliveryRes,
                    CurrentDemandRes,
                    WeldingDetectionRes,
                    SessionStopRes
                ]
            )
        }
        Protocol::Iso20 => match payload_type {
            DC_MAINSTREAM => {
                use iso15118_20::dc::{Message as B, decode};
                codes!(
                    decode(payload, &arena).ok()?,
                    B,
                    [
                        DcCableCheckRes,
                        DcChargeLoopRes,
                        DcChargeParameterDiscoveryRes,
                        DcPreChargeRes,
                        DcWeldingDetectionRes
                    ]
                )
            }
            MAINSTREAM => {
                use iso15118_20::common::{Message as B, decode};
                codes!(
                    decode(payload, &arena).ok()?,
                    B,
                    [
                        AuthorizationRes,
                        AuthorizationSetupRes,
                        MeteringConfirmationRes,
                        PowerDeliveryRes,
                        ScheduleExchangeRes,
                        ServiceDetailRes,
                        ServiceDiscoveryRes,
                        ServiceSelectionRes,
                        SessionSetupRes,
                        SessionStopRes
                    ]
                )
            }
            _ => None,
        },
    }
}

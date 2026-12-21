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



macro_rules! by_name {
    ($value:expr, $enum:path, [$($variant:ident),* $(,)?]) => {
        match $value {
            $(stringify!($variant) => Some(<$enum>::$variant),)*
            _ => None,
        }
    };
}

/// The payload with one field of a request changed: `service_id` (a ServiceDetailReq, the selected service of a payment
/// selection or an ISO 15118-20 ServiceSelectionReq), `extra_service_id` (a second selected service in a payment selection) or `payment_option` (`"Contract"` in a payment selection).
pub fn with_field(protocol: Protocol, payload_type: u16, payload: &[u8], field: &str, value: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut work = vec![0u8; 32 * 1024];
    let mut out = vec![0u8; 16 * 1024];
    let n = {
        let arena = Arena::new(&mut work);
        match protocol {
            Protocol::Din => {
                use din70121::def::BodyElementChoice as B;
                use din70121::body::EvPowerDeliveryParameterChoice;
                use din70121::body::EvChargeParameterChoice;
                use din70121::types::{PaymentOption, SelectedService, SelectedServiceList};
                let mut message = din70121::def::V2gMessage::decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
                let service_id = value.as_u64().map(|v| v as u16);
                let option = value.as_str().and_then(|v| match v {
                    "Contract" => Some(PaymentOption::Contract),
                    "ExternalPayment" => Some(PaymentOption::ExternalPayment),
                    _ => None,
                });
                let mut chosen = [SelectedService { service_id: 0, parameter_set_id: None }];
                let mut extra = [chosen[0]; 2];
                match message.body.body_element.as_mut() {
                    Some(B::ServiceDetailReq(r)) if field == "service_id" => r.service_id = service_id.ok_or("service_id: a number")?,
                    Some(B::ServicePaymentSelectionReq(r)) if field == "service_id" => {
                        chosen[0] = r.selected_service_list.selected_service.first().copied().ok_or("no selected service")?;
                        chosen[0].service_id = service_id.ok_or("service_id: a number")?;
                        r.selected_service_list = SelectedServiceList { selected_service: &chosen };
                    }
                    Some(B::ServicePaymentSelectionReq(r)) if field == "extra_service_id" => {
                        extra[0] = r.selected_service_list.selected_service.first().copied().ok_or("no selected service")?;
                        extra[1] = SelectedService { service_id: service_id.ok_or("service_id: a number")?, parameter_set_id: None };
                        r.selected_service_list = SelectedServiceList { selected_service: &extra };
                    }
                    Some(B::CableCheckReq(r)) if field == "ev_error_code" => {
                        r.dc_ev_status.ev_error_code = by_name!(value.as_str().unwrap_or_default(), din70121::types::DcEvErrorCode, [NoError, FailedRessTemperatureInhibit, FailedEvShiftPosition, FailedChargerConnectorLockFault, FailedEvressMalfunction, FailedChargingCurrentdifferential, FailedChargingVoltageOutOfRange, ReservedA, ReservedB, ReservedC, FailedChargingSystemIncompatibility, NoData]).ok_or("ev_error_code: a DcEvErrorCode name")?;
                    }
                    Some(B::PowerDeliveryReq(r)) if field == "ev_error_code" => {
                        let code = by_name!(value.as_str().unwrap_or_default(), din70121::types::DcEvErrorCode, [NoError, FailedRessTemperatureInhibit, FailedEvShiftPosition, FailedChargerConnectorLockFault, FailedEvressMalfunction, FailedChargingCurrentdifferential, FailedChargingVoltageOutOfRange, ReservedA, ReservedB, ReservedC, FailedChargingSystemIncompatibility, NoData]).ok_or("ev_error_code: a DcEvErrorCode name")?;
                        match r.ev_power_delivery_parameter.as_mut() {
                            Some(EvPowerDeliveryParameterChoice::Dc(p)) => p.dc_ev_status.ev_error_code = code,
                            _ => return Err("no DC EV status in this PowerDeliveryReq".into()),
                        }
                    }
                    Some(B::ChargeParameterDiscoveryReq(r)) if field == "requested_energy_transfer" => {
                        r.ev_requested_energy_transfer_type = by_name!(value.as_str().unwrap_or_default(), din70121::types::EvRequestedEnergyTransfer, [AcSinglePhaseCore, AcThreePhaseCore, DcCore, DcExtended, DcComboCore, DcUnique]).ok_or("requested_energy_transfer: an energy transfer mode name")?;
                    }
                    Some(B::ChargeParameterDiscoveryReq(r)) if field == "ev_maximum_current" => {
                        let amps = value.as_i64().ok_or("ev_maximum_current: a number")? as i16;
                        match &mut r.ev_charge_parameter {
                            EvChargeParameterChoice::Dc(p) => {
                                p.ev_maximum_current_limit.value = amps;
                                p.ev_maximum_current_limit.multiplier = 0;
                            }
                            _ => return Err("no DC charge parameter in this request".into()),
                        }
                    }
                    Some(B::ServicePaymentSelectionReq(r)) if field == "payment_option" => r.selected_payment_option = option.ok_or("payment_option: Contract or ExternalPayment")?,
                    _ => return Err(format!("no {field} to edit in this message")),
                }
                message.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?
            }
            Protocol::Iso2 => {
                use iso15118_2::body::BodyElementChoice as B;
                use iso15118_2::body::{EvChargeParameterChoice, EvPowerDeliveryParameterChoice};
                use iso15118_2::types::{PaymentOption, SelectedService, SelectedServiceList};
                let mut message = iso15118_2::def::V2gMessage::decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
                let service_id = value.as_u64().map(|v| v as u16);
                let option = value.as_str().and_then(|v| match v {
                    "Contract" => Some(PaymentOption::Contract),
                    "ExternalPayment" => Some(PaymentOption::ExternalPayment),
                    _ => None,
                });
                let mut chosen = [SelectedService { service_id: 0, parameter_set_id: None }];
                let mut extra = [chosen[0]; 2];
                match message.body.body_element.as_mut() {
                    Some(B::ServiceDetailReq(r)) if field == "service_id" => r.service_id = service_id.ok_or("service_id: a number")?,
                    Some(B::PaymentServiceSelectionReq(r)) if field == "service_id" => {
                        chosen[0] = r.selected_service_list.selected_service.first().copied().ok_or("no selected service")?;
                        chosen[0].service_id = service_id.ok_or("service_id: a number")?;
                        r.selected_service_list = SelectedServiceList { selected_service: &chosen };
                    }
                    Some(B::PaymentServiceSelectionReq(r)) if field == "extra_service_id" => {
                        extra[0] = r.selected_service_list.selected_service.first().copied().ok_or("no selected service")?;
                        extra[1] = SelectedService { service_id: service_id.ok_or("service_id: a number")?, parameter_set_id: None };
                        r.selected_service_list = SelectedServiceList { selected_service: &extra };
                    }
                    Some(B::CableCheckReq(r)) if field == "ev_error_code" => {
                        r.dc_ev_status.ev_error_code = by_name!(value.as_str().unwrap_or_default(), iso15118_2::types::DcEvErrorCode, [NoError, FailedRessTemperatureInhibit, FailedEvShiftPosition, FailedChargerConnectorLockFault, FailedEvressMalfunction, FailedChargingCurrentdifferential, FailedChargingVoltageOutOfRange, ReservedA, ReservedB, ReservedC, FailedChargingSystemIncompatibility, NoData]).ok_or("ev_error_code: a DcEvErrorCode name")?;
                    }
                    Some(B::PowerDeliveryReq(r)) if field == "ev_error_code" => {
                        let code = by_name!(value.as_str().unwrap_or_default(), iso15118_2::types::DcEvErrorCode, [NoError, FailedRessTemperatureInhibit, FailedEvShiftPosition, FailedChargerConnectorLockFault, FailedEvressMalfunction, FailedChargingCurrentdifferential, FailedChargingVoltageOutOfRange, ReservedA, ReservedB, ReservedC, FailedChargingSystemIncompatibility, NoData]).ok_or("ev_error_code: a DcEvErrorCode name")?;
                        match r.ev_power_delivery_parameter.as_mut() {
                            Some(EvPowerDeliveryParameterChoice::Dc(p)) => p.dc_ev_status.ev_error_code = code,
                            _ => return Err("no DC EV status in this PowerDeliveryReq".into()),
                        }
                    }
                    Some(B::ChargeParameterDiscoveryReq(r)) if field == "requested_energy_transfer" => {
                        r.requested_energy_transfer_mode = by_name!(value.as_str().unwrap_or_default(), iso15118_2::types::EnergyTransferMode, [AcSinglePhaseCore, AcThreePhaseCore, DcCore, DcExtended, DcComboCore, DcUnique]).ok_or("requested_energy_transfer: an energy transfer mode name")?;
                    }
                    Some(B::ChargeParameterDiscoveryReq(r)) if field == "ev_maximum_current" => {
                        let amps = value.as_i64().ok_or("ev_maximum_current: a number")? as i16;
                        match &mut r.ev_charge_parameter {
                            EvChargeParameterChoice::Dc(p) => {
                                p.ev_maximum_current_limit.value = amps;
                                p.ev_maximum_current_limit.multiplier = 0;
                            }
                            _ => return Err("no DC charge parameter in this request".into()),
                        }
                    }
                    Some(B::PaymentServiceSelectionReq(r)) if field == "payment_option" => r.selected_payment_option = option.ok_or("payment_option: Contract or ExternalPayment")?,
                    _ => return Err(format!("no {field} to edit in this message")),
                }
                message.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?
            }
            Protocol::Iso20 => {
                if payload_type != MAINSTREAM || field != "service_id" {
                    return Err(format!("no {field} to edit in payload type {payload_type:#06x}"));
                }
                use iso15118_20::common::{Message, decode};
                let service_id = value.as_u64().ok_or("service_id: a number")? as u16;
                match decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))? {
                    Message::ServiceDetailReq(mut m) => {
                        m.service_id = service_id;
                        m.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?
                    }
                    Message::ServiceSelectionReq(mut m) => {
                        m.selected_energy_transfer_service.service_id = service_id;
                        m.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?
                    }
                    _ => return Err("no service_id to edit in this message".into()),
                }
            }
        }
    };
    out.truncate(n);
    Ok(out)
}

macro_rules! header_of {
    ($message:expr, [$($variant:ident),* $(,)?]) => {
        match $message {
            $(Message::$variant(m) => m.header,)*
        }
    };
}

/// A SessionStopReq in place of the request `payload`, in the same session: the payload type of the result and the payload.
pub fn session_stop(protocol: Protocol, payload_type: u16, payload: &[u8], pause: bool) -> Result<(u16, Vec<u8>), String> {
    let mut work = vec![0u8; 32 * 1024];
    let mut out = vec![0u8; 4 * 1024];
    let arena = Arena::new(&mut work);
    let (new_type, n) = match protocol {
        Protocol::Din => {
            use din70121::def::BodyElementChoice as B;
            let mut message = din70121::def::V2gMessage::decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
            message.body.body_element = Some(B::SessionStopReq(din70121::body::SessionStop {}));
            (payload_type, message.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?)
        }
        Protocol::Iso2 => {
            use iso15118_2::body::{BodyElementChoice as B, SessionStopReq};
            use iso15118_2::types::ChargingSession;
            let mut message = iso15118_2::def::V2gMessage::decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
            let charging_session = if pause { ChargingSession::Pause } else { ChargingSession::Terminate };
            message.body.body_element = Some(B::SessionStopReq(SessionStopReq { charging_session }));
            (payload_type, message.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?)
        }
        Protocol::Iso20 => {
            use iso15118_20::common::{ChargingSession, SessionStopReq};
            let header = match payload_type {
                DC_MAINSTREAM => {
                    use iso15118_20::dc::{Message, decode};
                    let message = decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
                    header_of!(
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
                        ]
                    )
                }
                MAINSTREAM => {
                    use iso15118_20::common::{Message, decode};
                    let message = decode(payload, &arena).map_err(|e| format!("decode: {e:?}"))?;
                    header_of!(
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
                        ]
                    )
                }
                other => return Err(format!("no SessionStopReq in place of payload type {other:#06x}")),
            };
            let charging_session = if pause { ChargingSession::Pause } else { ChargingSession::Terminate };
            let message = SessionStopReq { header, charging_session, ev_termination_code: None, ev_termination_explanation: None };
            (MAINSTREAM, message.encode(&mut out).map_err(|e| format!("encode: {e:?}"))?)
        }
    };
    out.truncate(n);
    Ok((new_type, out))
}

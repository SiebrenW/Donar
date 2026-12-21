# donar-tester

A vehicle for testing a charger, controlled by another program. It runs one session at a time (DIN SPEC 70121, ISO 15118-2 or -20,
with `evcc-sim`'s settings) and is meant to be the vehicle of a conformance test suite: it can be held at each phase, and
what it sends can be made wrong.

```sh
donar-tester --interface eth1 --socket /run/donar-tester.sock
```

The control channel is a Unix socket speaking JSON lines. A request is `{"id": 1, "cmd": "...", ...}` and gets
`{"id": 1, "ok": true, ...}` or `{"id": 1, "ok": false, "error": "..."}`. Events are pushed on the same connection as
`{"event": "...", "seq": N, "t_ms": T, ...}` lines. One client at a time. The protocol version is 1 (`hello`).

## Commands

| cmd | arguments | what |
|---|---|---|
| `hello` | | version, protocols, interface |
| `start` | `settings`, `address`, `free_run` | starts a session. `settings` is an `evcc-sim` settings object (protocol `din70121`, `iso15118-2`, `iso15118-20`, TLS, limits, `stop_after`, `pause_after`, `control_pilot_wire`, `slac`, ...). `address` (`[fe80::1]:50000`) skips the SECC discovery. Without `free_run` the session is held before its first message |
| `live` | `command` | a command of the live state: `advance {to, stay}`, `run`, `stop`, `event {name: pause, renegotiate_services, renegotiate_schedule, pilot_emergency}`, `pilot {state}`, `limits {key, value}`, `measure` |
| `tamper` | `rule` | adds a fault, see below |
| `clear_tamper` | | removes all rules, injected bytes and silence |
| `inject` | `hex` | raw bytes for the connection, sent while the session waits for the charger (not while it is held) |
| `silence` | `on`, `ms` | the vehicle sends nothing (for `ms` milliseconds, or until `silence` off) |
| `sdp` | `options` | a raw SECC discovery request: `security`, `transport` (the bytes, so invalid values work), `tries`, `interval_ms`, `wait_ms`, `client_port`, `header` (a header edit), `datagram` (hex, the whole request), `destination`. The reply lists what came back |
| `mme` | `steps`: a script of raw HomePlug messages for SLAC at message level: `{"listen_ms": N}` or a send `{"type": "parm_req"\|"start_atten_char"\|"sound"\|"atten_char_rsp"\|"match_req"\|"validate_req", "run_id": hex8, "num_sounds", "time_out", "cnt", "result", "timer", "evse": "learned"\|mac, "dst", "patch": [[offset, value]], "repeat", "interval_ms"}`. `patch` overwrites bytes of the message body (behind the 19 byte header: application type 0, security type 1). The reply lists every frame sent (`tx`) and received (`rx`, with the decoded `message`), the vehicle's MAC and the charger's (learned from CM_SLAC_PARM.CNF). Frames are also events `mme_tx` and `mme_rx` |
| `status` | | `running`, the live state, frame counters, pending rules |
| `events` | `cursor` | the events after a sequence number |
| `shutdown` | | |

## Faults

`tamper` takes `{"fault": {...}, "match": {"payload_type": N, "skip": K}, "times": T}`: the fault is applied to the next `T`
V2GTP frames the vehicle writes that match (after skipping `K` matching ones). A frame is the unit; the session machine does
not know it was changed.

| `fault.kind` | |
|---|---|
| `header` | `protocol_version`, `inverse_version`, `payload_type`, `payload_length` (`"zero"`, `"smaller"` (half), `"larger"` (+4 bytes), `{"set": n}`) |
| `drop`, `duplicate` | |
| `delay` | `ms` |
| `replace` | `hex`: the whole frame |
| `replace_payload` | `hex`: the payload behind a correct header |
| `truncate` | `len` |
| `app_protocols` | `offers`: a list of `{namespace, major, minor, schema_id, priority}`: a SupportedAppProtocolReq with these offers is sent instead of the frame |
| `field` | `field`, `value`: one field of the request changed (decoded, changed, encoded again): `service_id` (a ServiceDetailReq, the selected service of a payment selection, the ISO 15118-20 ServiceSelectionReq) `extra_service_id` (a second selected service in a payment selection), `requested_energy_transfer` (an energy transfer mode name in a ChargeParameterDiscoveryReq, DIN and ISO 15118-2), `ev_maximum_current` (amperes, DC ChargeParameterDiscoveryReq), `ev_error_code` (a DC_EVErrorCode name in the DC status of a PowerDeliveryReq or CableCheckReq) or `payment_option` (`"Contract"`/`"ExternalPayment"`, DIN and ISO 15118-2 payment selection) |
| `session_stop` | `pause` (default false): a SessionStopReq (Terminate, or Pause) in the same session is sent instead of the frame: the vehicle stops for a reason of its own at that point |
| `replay` | `n`: the `n`th frame the vehicle wrote in this session (1 is the first) is sent instead: a valid message in the wrong place |
| `session_id` | `hex` (8 bytes): the message is decoded with the protocol's codec, its SessionID changed and encoded again (DIN, ISO 15118-2, ISO 15118-20 common and DC messages) |

`0x8001` is the SupportedAppProtocol messages and, in DIN and ISO 15118-2, every message; in ISO 15118-20 the common
messages are `0x8002` and the DC ones `0x8004`.

## Events

`started`, `sdp`, `connected`, `tls`, `slac`, `finished` (`completed`, `outcome` or `error`); `tx_frame` (`n`, `payload_type`,
`len`, `sent`, `fault`, and the original `frame` as hex when a fault was applied), `rx_frame` (`payload_type`, `len`, `header`), `rx_msg` (`msg`, `code`, `body`: the fields of the response as JSON, `schema_id` for the SupportedAppProtocolRes: the charger's response code, also when the vehicle does not expect that message), `rx_bad_header`, `tx_inject`, `tamper_failed`; and what
the session machine logs: `msg_tx`, `msg_rx`, `state`, `response` (`protocol`, `msg`, `code`), `session_set_up`, `ended`,
`violation`, `response_code_not_allowed`, `ignored`, `decode_failed`, `rx_payload`, and `record` (the debug text of any other).
The `violation`, `response_code_not_allowed`, `ignored` and `decode_failed` events are the vehicle finding fault with the
charger.

## Not (yet) covered

- A fault in a field other than the SessionID needs a typed edit per message. Until then use `replace_payload`.
- SLAC at message level; `start` with `slac` runs the vehicle's own matching.
- A frame the charger sends cannot be changed or dropped.
- The control pilot is the wire of `evcc-sim` (`control_pilot_wire`: two files); the host that owns the real or simulated
  pilot keeps them in step.

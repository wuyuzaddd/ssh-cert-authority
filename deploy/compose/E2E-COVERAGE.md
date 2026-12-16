# S13 compose core E2E coverage matrix (T150)

`scripts/compose-e2e.sh` runs the core access-flow scenarios against the real
compose CA service (`cmd/ca-service`), real Postgres, the development mock
OpenBao Transit KMS/IdP, the Linux Target sshd and a TCP-only ProxyJump
TransportHop sshd (`hop-sshd`, compose profile `e2e`). The contract pin is
checked against `contract-v1.5.1` before the run; no wire contract, API schema
or Go contract model is changed by this test.

All HTTP calls use HTTPS with the runtime dev server CA and real certificate
verification (`ssl` defaults, no verification bypass). Device calls present
the enrolled mTLS client certificate plus device token; approval calls present
the GUI device certificate plus a short-lived approver JWT whose mTLS
fingerprint claim is bound to that certificate. Issued OpenSSH user
certificates are parsed with `ssh-keygen -L`, installed for the real `ssh`
client, and used to authenticate to the real Target sshd with host-key
verification enabled.

## Scenarios and evidence

| Scenario | Compose E2E evidence (`scripts/compose-e2e.sh`) | Contract/audit assertions |
|---|---|---|
| **DIRECT** | `ca-admin` one-time enrollment token -> `POST /v1/devices/enroll` -> `POST /v1/certificates` (DIRECT, `App_Context=ssh`, `DECLARED`) -> approver decision with device-signed assertion -> `GET /v1/certificates/{id}` ISSUED -> certificate installed for real `ssh` -> real login to Target sshd (`DIRECT_E2E_OK`) -> login without certificate fails | Pending item is DIRECT with no transport hop; certificate principals `smoke`, KeyID `sshca:<RequestID>`, no device UUID in principals/KeyID/comment; audit `REQUEST_RECEIVED`/`APPROVAL_GRANTED`/`CERTIFICATE_ISSUED` carry subject/initiator/target, assertion verified, serial and CA key ID; exported audit + container logs contain no tokens/private keys |
| **Via Transport Hop** | Enroll Linux hop device; Windows GUI initiator requests VIA_TRANSPORT_HOP to Target with `TransportHop_*` + `PROCESS_TREE`; self-approval -> ISSUED; certificate has `permit-port-forwarding`; real `ssh -F ... -J hop` ProxyJump login to Target sshd (`HOP_E2E_OK`); hop container holds only `/trust/ca.pub`, no user keys or target certificate/private key | Pending and audit carry `ConnectionMode=VIA_TRANSPORT_HOP`, declared/registered `TransportHop_UUID/Hostname/IP/Session_ID`, Initiator UUID is the Windows device and Target is separate; transport hop does not become an authenticated Initiator |
| **App Context degraded** | Same TransportHop flow with `App_Context=unknown`, `App_Context_Source=UNAVAILABLE`; pending inbox risk assessment and approval -> ISSUED; negative: UNAVAILABLE with non-`unknown` App_Context returns `422 VALIDATION_FAILED` | Pending risk flags include `APP_CONTEXT_UNAVAILABLE` and `UNKNOWN_APP_CONTEXT` (contract IP ambiguity flags may also appear because compose loopback maps the observed source to the bridge gateway; level is MEDIUM/HIGH accordingly); audit events record `App_Context=unknown`, `App_Context_Source=UNAVAILABLE` and the hop declaration |
| **Two-person approval** | Policy target group requires `required_approvals=2` with a policy-routed primary and two secondary devices. Secondary deciding first is `403 FORBIDDEN`; primary approves and request remains PENDING with no certificate; duplicate primary device is `409 APPROVAL_ALREADY_DECIDED`; another device of the same Subject is `409 APPROVAL_ALREADY_DECIDED`; unrouted GUI device is `403 FORBIDDEN`; second distinct Subject (non-initiator Bob) approves -> ISSUED -> real sshd login (`TWO_PERSON_E2E_OK`) | Exactly two `APPROVAL_GRANTED` events with distinct Subjects Alice/Bob and distinct devices; at least one non-initiator; no `SINGLE_DEVICE_EXCEPTION`; route-first rejection recorded as `APPROVAL_ROUTING_DENIED` with machine reason and no `ApprovedAt`; one `CERTIFICATE_ISSUED` |
| **Single-Device Mode** | CA recreated with `SSHCA_POLICY_FILE=/etc/sshca/policy-single-device.yaml` (`single_device_mode: true`, `required_approvals: 1`, no two-person target group) while Postgres state persists; request -> one approval -> ISSUED -> real sshd login (`SINGLE_DEVICE_E2E_OK`); second approval attempt after issuance returns `409 APPROVAL_ALREADY_DECIDED` | Exactly one `APPROVAL_GRANTED`; `Policy_Reasons` contains `SINGLE_DEVICE_EXCEPTION` (no fabricated second approver); main default policy kept `single_device_mode=false` and two-person target still required two approvals |
| **Negative auth/token/mTLS** | Enrollment wrong/replayed token -> `401 UNAUTHENTICATED`; device token without mTLS -> `401`; invalid/mismatched device token+certificate -> `401`; device token as approver token and approver token as device token -> `401`; self-signed/untrusted client certificate and wrong server CA fail TLS verification; DIRECT with hop fields / invalid hop declarations rejected (`422`/`403 DEVICE_MISMATCH`) | Error bodies never echo presented tokens; all requests use real CA-verified HTTPS/mTLS |
| **Audit export/leak scan** | `ca-audit-export` exports pending events to a temporary in-container WORM directory, parsed and removed; final scan of exported audit JSONL and compose logs checks no enrollment token, device token, approver token, HMAC secret or private-key marker leaked | Exercises the deployment export seam without committing artifacts; device UUIDs never appear in certificate Principal/KeyID/Comment |

The script uses fresh volumes, distinct loopback ports when not supplied by
environment, a 0700 temporary directory (removed on exit), and removes the
compose project and volumes on success, failure and interrupt. `CI` runs the
script twice with fixed isolated ports to exercise repeatability.

## Platform/client coverage boundaries

Linux compose runs the server-side protocol, real CA/mTLS/Postgres/signer
HTTP path and real Linux initiator/target SSH behavior. Platform GUI and
client daemon implementations live in their own repositories and remain
covered by their own required CI gates (no client source changes were needed
for T150):

| Capability | Covered here (compose) | Platform client CI evidence (existing suites, unchanged by T150) |
|---|---|---|
| Linux headless CLI/daemon + trust sync/real `sshd` paths | Server-side DIRECT enrollment/request/approval/issuance, real `ssh` client cert login, real Target sshd verification | `wuyuzaddd/ssh-ca-linux` Go tests: `internal/e2e` (CLI/daemon/trust sync with fake bindings and real `ssh`/`sshd` gated tests), `internal/daemon`, `internal/trust`, `internal/sshcert`, `internal/sshagent`, `internal/pam*`; CI run on 2026-12-16 (`CI` on `integration/s13`): https://github.com/wuyuzaddd/ssh-ca-linux/actions/runs/49794430381 |
| Windows GUI initiator, approval inbox/decision UI, TransportHop declaration, degraded App Context, two-person/second-approver UI | Server-side HTTPS/mTLS/approver JWT/assertion verification, ProxyJump boundary and audit/risk metadata for the same flows | `wuyuzaddd/bwssh` `.NET` tests: `CaS10EndToEndTests` (real loopback HTTPS/mTLS + pinned TLS + mock approver-token IdP), `CaMockEndToEndTests`, `CaTlsTests`, `CaApprovalTests`, `CaAppIntegrationTests`, `CaDeviceLifecycleTests`; Windows x64/arm64 CI jobs on 2026-12-16 (`CI` on `integration/s13`): https://github.com/wuyuzaddd/bwssh/actions/runs/49794277452 |
| Windows GUI installers/UI copy/system tray | Not executable in Linux compose; UI/installer behavior is outside T150 | Same bwssh CI run covers Windows x64/arm64 build/test gates; macOS is deferred/manual and is **not** claimed green |
| Manual real target-host sshd acceptance and real CA + client BreakGlass offline activation | Not claimed by T150 compose mock stack | Separate manual acceptance gates recorded in S13 handoff; T150 does not report them as executed |

Mock OpenBao Transit and mock IdP remain development/acceptance-only
boundaries (see `deploy/compose/README.md`). No production KMS/IdP, GUI feature
work, new wire contract fields/endpoints or S12 BreakGlass manual gate is
claimed by this coverage.

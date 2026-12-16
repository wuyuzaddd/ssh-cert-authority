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
verification enabled. All token `iat`/`auth_time`/`exp` claims and the
approval `authenticated_at` are derived from one harness clock source (one
captured `now` per token/decision pair; waits use monotonic deadlines), keeping
timestamps consistent within CA skew and expiry windows.

All scenario audit events are checked for data-dictionary §3.5 reconciliation:
`Declared_Initiator_IP`, `Observed_Source_IP`, `IP_Resolution`,
`Declared_IP_Class`, `Observed_IP_Class` and `Effective_Public_IP` must match
the declared endpoint, observed source and §3.5 resolution rules; TransportHop
events also carry `TransportHop_UUID/Hostname/IP/Session_ID` and
`Declared_TransportHop_IP`, while DIRECT events must omit those fields.
Certificate leak checks cover every known device UUID, including Target and
hop device UUIDs, across principals, KeyID, comment and parsed certificate
fields. Every HTTP response (body and headers) is checked not to echo the
presented bearer token; printed response snippets, exception messages and
diagnostics use centralized redaction; audit/log scans reject exact secret
values plus private-key, Authorization/Bearer, JWT and token-value patterns;
and raw compose logs are skipped when a leak scan fails (or when
`SKIP_DIAGNOSTIC_LOGS=1` is set).

## Scenarios and evidence

| Scenario | Compose E2E evidence (`scripts/compose-e2e.sh`) | Contract/audit assertions |
|---|---|---|
| **DIRECT** | `ca-admin` one-time enrollment token -> `POST /v1/devices/enroll` -> `POST /v1/certificates` (DIRECT, `App_Context=ssh`, `DECLARED`) -> approver decision with device-signed assertion -> `GET /v1/certificates/{id}` ISSUED -> certificate installed for real `ssh` -> real login to Target sshd (`DIRECT_E2E_OK`) -> login without certificate fails | Pending item is DIRECT with no transport hop; certificate principals `smoke`, KeyID `sshca:<RequestID>`, no device UUID (including Target/hop UUIDs) in principals/KeyID/comment/parsed certificate fields; audit `REQUEST_RECEIVED`/`APPROVAL_GRANTED`/`CERTIFICATE_ISSUED` carry subject/initiator/target, §3.5 reconciliation fields, assertion verified, serial and CA key ID; exported audit + container logs contain no tokens/private keys |
| **Via Transport Hop** | Enroll Linux hop device; Windows GUI initiator requests VIA_TRANSPORT_HOP to Target with `TransportHop_*` + `PROCESS_TREE`; self-approval -> ISSUED; certificate has `permit-port-forwarding`; real `ssh -F ... -J hop` ProxyJump login to Target sshd (`HOP_E2E_OK`); hop container holds only `/trust/ca.pub`, no user keys or target certificate/private key | Pending and audit carry `ConnectionMode=VIA_TRANSPORT_HOP`, declared/registered `TransportHop_UUID/Hostname/IP/Session_ID`, Initiator UUID is the Windows device and Target is separate; transport hop does not become an authenticated Initiator |
| **App Context degraded** | Same TransportHop flow with `App_Context=unknown`, `App_Context_Source=UNAVAILABLE`; pending inbox risk assessment and approval -> ISSUED; negative: UNAVAILABLE with non-`unknown` App_Context returns `422 VALIDATION_FAILED` | Pending risk flags include `APP_CONTEXT_UNAVAILABLE` and `UNKNOWN_APP_CONTEXT` (contract IP ambiguity flags may also appear because compose loopback maps the observed source to the bridge gateway; level is MEDIUM/HIGH accordingly); audit events record `App_Context=unknown`, `App_Context_Source=UNAVAILABLE` and the hop declaration |
| **Two-person approval** | Policy target group requires `required_approvals=2` with a policy-routed primary and two secondary devices. Secondary deciding first is `403 FORBIDDEN`; primary approves and request remains PENDING with no certificate; duplicate primary device is `409 APPROVAL_ALREADY_DECIDED`; another device of the same Subject is `409 APPROVAL_ALREADY_DECIDED`; unrouted GUI device is `403 FORBIDDEN`; second distinct Subject (non-initiator Bob) approves -> ISSUED -> real sshd login (`TWO_PERSON_E2E_OK`) | Exactly two `APPROVAL_GRANTED` events with distinct Subjects Alice/Bob and distinct devices; at least one non-initiator; no `SINGLE_DEVICE_EXCEPTION`; route-first rejection recorded as `APPROVAL_ROUTING_DENIED` with machine reason and no `ApprovedAt`; one `CERTIFICATE_ISSUED` |
| **Single-Device Mode** | CA recreated with `SSHCA_POLICY_FILE=/etc/sshca/policy-single-device.yaml` (`single_device_mode: true`, `required_approvals: 1`, no two-person target group) while Postgres state persists; request -> one approval -> ISSUED -> real sshd login (`SINGLE_DEVICE_E2E_OK`); second approval attempt after issuance returns `409 APPROVAL_ALREADY_DECIDED` | Exactly one `APPROVAL_GRANTED`; `Policy_Reasons` contains `SINGLE_DEVICE_EXCEPTION` (no fabricated second approver); main default policy kept `single_device_mode=false` and two-person target still required two approvals |
| **Negative auth/token/mTLS** | Enrollment wrong/replayed token -> `401 UNAUTHENTICATED`; device token without mTLS -> `401`; invalid/mismatched device token+certificate -> `401`; device token as approver token and approver token as device token -> `401`; malformed, expired, wrong-scope and wrong-device-certificate-bound approver tokens -> `401`; self-signed/untrusted client certificate and wrong server CA fail TLS verification; DIRECT with hop fields / invalid hop declarations rejected (`422`/`403 DEVICE_MISMATCH`) | No response body or header echoes a presented token; printed errors are redacted centrally; all requests use real CA-verified HTTPS/mTLS |
| **Audit export/leak scan** | `ca-audit-export` exports pending events to a temporary in-container WORM directory, parsed and removed; final scan of exported audit JSONL and compose logs checks exact enrollment/device/approver tokens, HMAC secret and wrong/invalid tokens plus private-key, Authorization/Bearer, JWT and token-value patterns | Exercises the deployment export seam without committing artifacts; all known device UUIDs (including Target and hop UUIDs) never appear in certificate Principal/KeyID/Comment/fields; raw compose logs are not dumped after a leak scan failure |

The script uses fresh volumes, distinct loopback ports when not supplied by
environment, a 0700 temporary directory (removed on exit), and removes the
compose project and volumes on success, failure and interrupt. `CI` runs the
script twice with fixed isolated ports to exercise repeatability.

## T151 trust lifecycle E2E (`scripts/trust-lifecycle-e2e.sh`)

`scripts/trust-lifecycle-e2e.sh` runs against the same real compose stack with
`deploy/compose/policy-trust-lifecycle.yaml` (same CA/Postgres/mock
OpenBao/IdP/Target sshd topology; `break_glass_allowed=true` enables a real
BreakGlass cache issuance). It reuses the T150 harness helpers for real
TLS/mTLS, `ca-admin` enrollment, approval assertions, audit export and
redaction, and runs the following externally observable checks:

| Scenario | Compose E2E evidence (`scripts/trust-lifecycle-e2e.sh`) | Contract/audit assertions |
|---|---|---|
| **Device revocation cascade** | Real `POST /v1/devices/{uuid}/revoke` with `adminToken`+mTLS while a standard cert, a BreakGlass cache cert, a pending request and four concurrent approval/issuance workers are in flight; same-key replay + new-key repeat are no-ops; admin `GET /v1/devices/{uuid}` and `/events` | Response `202` with `approval_capable=false`, `certificates_revoked` covering every committed cert, `krl_version_pending=true`; device status has `revoked_at`/`approval_revoked_at`/`reason`; exactly one `DEVICE_REVOKED` event with actor/reason/details; revoked mTLS fails the TLS handshake, old token and a token bound to the revoked device UUID fail `401 UNAUTHENTICATED`; pending post-revoke request ends `FAILED INTERNAL_ERROR` with no certificate; BreakGlass entitlement revoke reports `revoked_cache_certificates=0` (cache already cleared); race requests are either `ISSUED` with serial queued or `FAILED` with no cert; exported audit has exactly one `CERTIFICATE_REVOKED` per serial (STANDARD and BREAK_GLASS_CACHE) and `ISSUANCE_FAILED` for failed requests |
| **KRL ETag/304 and sshd rejection** | Baseline `GET /v1/revocations/krl`; conditional `If-None-Match` 304; wrong ETag 200 unchanged; after revocation 200 with a new ETag/version/bytes; conditional 304 on the new ETag; `ssh-keygen -Q -l -f` and `ssh-keygen -Q -f KRL cert` parse/flag every revoked serial; install the KRL into Target sshd (`RevokedKeys /etc/ssh/revoked_keys`), restart/reload, then real `ssh` login with the revoked cert fails while a valid observer cert succeeds | `Content-Type: application/octet-stream`, `ETag="krl-<version>"`, `X-KRL-Version` monotonic, `X-KRL-Generated-At` RFC3339, OpenSSH `SSHKRL\n\x00` magic; revoked cert still works before Target KRL sync (proving sync is what revokes it) and fails after sync with `target-sshd` logging the revoked-key refusal; no token/key material in exported audit or compose logs |
| **CA public-key four-phase rotation and rollback drill** | External `ca-admin key add/deprecate/revoke` processes plus HTTP bundle/KRL reads; aborted-candidate rollback before cutover (add ACTIVE, revoke candidate, old stays ACTIVE); phase 1 add new ACTIVE (two ACTIVE, convergence watermark); phase 2 deprecate old with exact floor `deprecated_at + max_ttl + skew` (short grace rejected, bundle unchanged); phase 3 grace elapsed/watermarks + client convergence gate; phase 4 revoke old (REVOKED + new ACTIVE); negative last-ACTIVE deprecate/revoke, invalid `REVOKED -> DEPRECATED`, duplicate/repeated revoke, wrong ETags; sync bundle-derived trust set into Target sshd and verify old-CA-signed cert is rejected | Every bundle has `bundle_version`/`ETag="bundle-<version>"` monotonic and at least one `ACTIVE` key with contract-required fields on `DEPRECATED` (`deprecated_at`, `grace_period_ends_at`, `replaced_by_key_id`) and `REVOKED` (`revoked_at`, `revocation_reason`); grace floor ≥ max certificate TTL (3600s from `ca.env`) + clock skew (30s), exact boundary accepted and 1s short rejected; contraction gate refuses stale client bundle watermarks and unelapsed grace without mutating CA state; rollback refusal after deprecation keeps old `DEPRECATED` and new `ACTIVE` and leaves bundle ETag unchanged; KRL remains stable parseable across rotation with ETag/304 and still carries old-key revocations |

The rotation drill uses explicit deterministic `--deprecated-at` /
`--grace-period-ends-at` timestamps so the exact grace-floor boundary and the
post-grace stage gates execute without a wall-clock wait. The compose mock
OpenBao holds one development signing key, so the drill exercises the
production trust-metadata lifecycle (`ca_keys`, immutable bundles, KRL and
Target trust convergence/contraction) through the real CA process/`ca-admin`;
swapping the actual KMS signer key is a production KMS/HSM operation (explicitly
out of T151 scope) and remains recorded in `TODO.md`. T151 also adds a standard
issuance check: `MarkIssued` locks the initiating device on the same authority
lock used by revocation and commits terminal `FAILED`/`ISSUANCE_FAILED` with no
certificate when the device is revoked first; if issuance commits first,
revocation queues its serial. Real-Postgres race coverage is in
`TestIntegrationT151StandardIssuanceAndDeviceRevokeRace` (run under `-race`).

## Platform/client coverage boundaries

Linux compose runs the server-side protocol, real CA/mTLS/Postgres/signer
HTTP path and real Linux initiator/target SSH behavior. Platform GUI and
client daemon implementations live in their own repositories and remain
covered by their own required CI gates (no client source changes were needed
for T150):

| Capability | Covered here (compose) | Platform client CI evidence (existing suites, unchanged by T150) |
|---|---|---|
| Linux headless CLI/daemon + trust sync/real `sshd` paths | Server-side DIRECT enrollment/request/approval/issuance, real `ssh` client cert login, real Target sshd verification | `wuyuzaddd/ssh-ca-linux` Go tests: `internal/e2e` exercises the CLI/daemon/trust-helper flows against a mock CA and fake `ssh`/`sshd`/`systemctl` binaries (not a real CA or login), while the enforced real component test is `internal/daemon` `TestS113RealSSHAgentAndCertificateFilePaths` (run explicitly as root with `SSH_CA_REQUIRE_REAL_SSHD=1` and a no-skip guard in CI), alongside `internal/daemon`, `internal/trust`, `internal/sshcert`, `internal/sshagent`, `internal/pamauth`; CI run on 2026-12-16 (`CI` on `integration/s13`, commit `8e989ca60db2462510ee07055e2513bea8e462f5`): https://github.com/wuyuzaddd/ssh-ca-linux/actions/runs/49794430381 |
| Windows GUI initiator, approval inbox/decision UI, TransportHop declaration, degraded App Context, two-person/second-approver UI | Server-side HTTPS/mTLS/approver JWT/assertion verification, ProxyJump boundary and audit/risk metadata for the same flows | `wuyuzaddd/bwssh` `.NET` tests: `CaS10EndToEndTests` (real loopback HTTPS/mTLS + pinned TLS + mock approver-token IdP), `CaMockEndToEndTests`, `CaTlsTests`, `CaApprovalTests`, `CaAppIntegrationTests.cs` (`CaAgentIntegrationTests`/`CaRuntimeTests`), `CaDeviceLifecycleTests`; Windows x64/arm64 CI jobs on 2026-12-16 (`CI` on `integration/s13`, commit `ec033da1ca2d7e0d1f515e1b4d0682b28d4330f9`): https://github.com/wuyuzaddd/bwssh/actions/runs/49794277452 |
| Windows GUI installers/UI copy/system tray | Not executable in Linux compose; UI/installer behavior is outside T150 | Same bwssh CI run covers Windows x64/arm64 build/test gates; macOS is deferred/manual and is **not** claimed green |
| Linux/Windows client trust-sync daemons (CA bundle/KRL file sync, privilege helper, timer) in T151 | T151 verifies server bundle/KRL HTTP/ETag/304, real Target sshd `RevokedKeys` rejection and deployment-level trust-file convergence/contraction; it does not run client daemon binaries in Linux compose | Client sync/helper implementations remain covered by their own repository CI (`wuyuzaddd/ssh-ca-linux` trust/daemon tests and `wuyuzaddd/bwssh` .NET mTLS/Core tests); no client source changes are required by T151 and no cross-repo CI claim is made here |
| Manual real target-host sshd acceptance and real CA + client BreakGlass offline activation | Not claimed by T150/T151 compose mock stack | Separate manual acceptance gates recorded in S13 handoff; T150/T151 do not report them as executed |

Mock OpenBao Transit and mock IdP remain development/acceptance-only
boundaries (see `deploy/compose/README.md`). No production KMS/IdP, GUI feature
work, new wire contract fields/endpoints or S12 BreakGlass manual gate is
claimed by this coverage.

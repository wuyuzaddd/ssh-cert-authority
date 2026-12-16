#!/usr/bin/env python3
"""T151 trust-lifecycle E2E: device revocation, KRL and CA key rotation drill.

Runs against the real compose stack (CA service, Postgres, mock OpenBao/IdP,
Linux Target sshd). It reuses the T150 harness helpers for real TLS/mTLS,
enrollment, approval assertions, audit export and redaction, and adds:

* device revocation with approval-capability/token/mTLS invalidation, pending
  request fail-closed issuance, BreakGlass cache clearance, KRL queueing and
  concurrent issuance/renewal race assertions;
* KRL ETag/304/X-KRL-* headers, ssh-keygen -Q parsing and real Target sshd
  rejection of a revoked certificate after KRL sync;
* a four-phase CA public-key lifecycle drill through the external ca-admin CLI
  and HTTP bundle/KRL endpoints, including bundle_version watermarks, the
  at-least-one-ACTIVE invariant, grace floor boundaries, client convergence
  before contraction, fail-closed rollback paths and KRL safety.

Generated keys, tokens and state stay in a 0700 temporary directory or in
memory; nothing is written into the repository and no token/key material is
printed. The isolated compose project and its volumes are removed on success,
failure and interrupt (SSHCA_COMPOSE_KEEP=1 keeps them for inspection).
"""

from __future__ import annotations

import datetime
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

# Never leave generated .pyc files in the repository scripts directory.
sys.dont_write_bytecode = True

# Select a distinct isolated project name before importing the shared T150
# harness, which derives its compose project from this variable at import time.
os.environ.setdefault("SSHCA_COMPOSE_PROJECT", f"sshca-s13-trust-{os.getpid()}")

from compose_e2e import (  # noqa: E402
    COMPOSE_FILE,
    PROJECT,
    ROOT,
    SUBJECT_ALICE,
    SUBJECT_ALICE_ACCOUNT,
    TARGET_DEVICE,
    TARGET_HOSTNAME,
    TARGET_IP,
    ComposeRunner,
    Device,
    E2EError,
    Harness,
    HarnessClock,
    IssuedRequest,
    LeakScanError,
    REDACTOR,
    allocate_ports,
    check_contract_pin,
    fail,
    require_tools,
    resolve_contract_dir,
)


def log(message: str):
    print(f"trust lifecycle e2e: {REDACTOR.redact(message)}", flush=True)


REVOKED_DEVICE = "40000000-0000-4000-8000-000000000001"
OBSERVER_DEVICE = "40000000-0000-4000-8000-000000000002"
OLD_CA_KEY_ID = "compose-dev-ca"
ABORTED_CA_KEY_ID = "ca-t151-aborted"
ROTATION_CA_KEY_ID = "ca-t151-rotation"


class TrustLifecycleHarness(Harness):
    def __init__(self, runner: ComposeRunner, tmp: Path,
                 clock: HarnessClock | None = None):
        super().__init__(runner, tmp, clock)
        self.krl_last_version: int | None = None
        self.krl_last_etag: str | None = None
        self.krl_last_body: bytes = b""
        self.bundle_last_version: int | None = None
        self.bundle_last_etag: str | None = None
        self.issued_serials: dict[str, dict] = {}
        self.failed_request_ids: list[str] = []
        self.issued_request_ids: list[str] = []
        self.break_glass_request_id = ""

    # --------------------------------------------------------------- helpers --
    def iso_epoch(self, epoch: float) -> str:
        return datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    @staticmethod
    def same_timestamp(a: object, b: object) -> bool:
        if not isinstance(a, str) or not isinstance(b, str):
            return a == b

        def normalize(value: str) -> str:
            value = value.replace("Z", "+00:00")
            return re.sub(r"(\.\d{6})\d+", r"\1", value)

        try:
            left = datetime.datetime.fromisoformat(normalize(a))
            right = datetime.datetime.fromisoformat(normalize(b))
        except ValueError:
            return a == b
        return left == right

    def admin_token(self, expires_in: int = 300) -> str:
        now = int(self.clock.now_epoch())
        return self.make_jwt({
            "sub": "admin@corp.example.com",
            "aud": "sshca-admin",
            "role": "admin",
            "iss": "sshca",
            "iat": now,
            "exp": now + expires_in,
            "jti": secrets.token_hex(16),
        })

    def device_token_for(self, device_uuid: str, fingerprint: str,
                         expires_in: int = 300) -> str:
        now = int(self.clock.now_epoch())
        return self.make_jwt({
            "sub": device_uuid,
            "aud": "sshca-device",
            "role": "cli",
            "mtls_fingerprint_sha256": fingerprint,
            "iss": "sshca",
            "iat": now,
            "exp": now + expires_in,
            "jti": secrets.token_hex(16),
        })

    def ca_admin(self, *args: str, expect_success: bool = True) -> subprocess.CompletedProcess:
        cmd = [
            "docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE),
            "--profile", "e2e", "run", "--rm", "--no-deps", "-T", "ca",
            "ca-admin", *args,
        ]
        proc = subprocess.run(cmd, env=self.runner.env(), text=True,
                              capture_output=True, timeout=120)
        if expect_success and proc.returncode != 0:
            fail(f"ca-admin {' '.join(args[:2])} failed (exit {proc.returncode}): "
                 f"{(proc.stderr or proc.stdout)[-600:]}")
        return proc

    def ca_public_key(self, name: str) -> str:
        path = self.tmp / name
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(path)],
            check=True, capture_output=True, timeout=30,
        )
        pub_path = Path(str(path) + ".pub")
        fields = pub_path.read_text(encoding="utf-8").strip().split()
        if len(fields) < 2:
            fail("ssh-keygen wrote an invalid CA public key")
        line = fields[0] + " " + fields[1]
        # Only the public key is imported; remove both generated files at once.
        for generated in (path, pub_path):
            try:
                generated.unlink()
            except FileNotFoundError:
                pass
        return line

    def compose_env_int(self, name: str, default: int) -> int:
        data = (ROOT / "deploy" / "compose" / "ca.env").read_text(encoding="utf-8")
        values: dict[str, str] = {}
        for line in data.splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
        raw = values.get(name)
        if raw is None:
            return default
        try:
            return int(raw)
        except ValueError:
            fail(f"ca.env {name} is not an integer")

    # ---------------------------------------------------------------- HTTP ----
    def fetch_bundle(self, device: Device, *, if_none_match: str | None = None,
                     expect_status: int = 200) -> tuple[int, dict[str, str], dict | None]:
        headers = {"If-None-Match": if_none_match} if if_none_match else None
        status, response_headers, raw = self.request(
            "GET", "/v1/ca/public-keys", device=device, headers=headers,
        )
        if status != expect_status:
            fail(f"GET /v1/ca/public-keys: HTTP {status}, want {expect_status}: "
                 f"{raw[:300].decode('utf-8', 'replace')}")
        if status == 304:
            if raw:
                fail("bundle 304 response returned a body")
            if response_headers.get("etag") != if_none_match:
                fail(f"bundle 304 ETag {response_headers.get('etag')!r} != {if_none_match!r}")
            return status, response_headers, None
        bundle = json.loads(raw.decode("utf-8"))
        if bundle.get("schema_version") != "1.0":
            fail(f"bundle schema_version = {bundle.get('schema_version')!r}")
        version = bundle.get("bundle_version")
        etag = response_headers.get("etag")
        if not isinstance(version, int) or version < 1:
            fail(f"bundle_version = {version!r}")
        if etag != f'"bundle-{version}"':
            fail(f"bundle ETag = {etag!r}, want \"bundle-{version}\"")
        keys = bundle.get("keys")
        if not isinstance(keys, list) or not keys:
            fail(f"bundle keys missing: {bundle}")
        active = [key for key in keys if key.get("status") == "ACTIVE"]
        if not active:
            fail(f"bundle has no ACTIVE CA key: {keys}")
        if len(keys) > 16:
            fail(f"bundle has {len(keys)} keys, contract max is 16")
        if self.bundle_last_version is not None and version < self.bundle_last_version:
            fail(f"bundle_version regressed: {self.bundle_last_version} -> {version}")
        self.bundle_last_version = version
        self.bundle_last_etag = etag
        return status, response_headers, bundle

    def fetch_krl(self, device: Device, *, if_none_match: str | None = None,
                  expect_status: int = 200) -> tuple[int, dict[str, str], bytes]:
        headers = {"If-None-Match": if_none_match} if if_none_match else None
        status, response_headers, raw = self.request(
            "GET", "/v1/revocations/krl", device=device, headers=headers,
        )
        if status != expect_status:
            fail(f"GET /v1/revocations/krl: HTTP {status}, want {expect_status}: "
                 f"{raw[:300].decode('utf-8', 'replace')}")
        if status == 304:
            if raw:
                fail("KRL 304 response returned a body")
            if response_headers.get("etag") != if_none_match:
                fail(f"KRL 304 ETag {response_headers.get('etag')!r} != {if_none_match!r}")
            return status, response_headers, b""
        etag = response_headers.get("etag")
        version_header = response_headers.get("x-krl-version")
        generated_header = response_headers.get("x-krl-generated-at")
        if not etag or not re.fullmatch(r'"krl-[0-9]+"', etag):
            fail(f"KRL ETag = {etag!r}")
        if not version_header or not re.fullmatch(r"[0-9]+", version_header):
            fail(f"KRL X-KRL-Version = {version_header!r}")
        version = int(version_header)
        if etag != f'"krl-{version}"':
            fail(f"KRL ETag {etag!r} does not match X-KRL-Version {version}")
        if not generated_header:
            fail("KRL missing X-KRL-Generated-At")
        try:
            parsed_generated = datetime.datetime.fromisoformat(
                generated_header.replace("Z", "+00:00")
            )
        except ValueError as exc:
            fail(f"KRL X-KRL-Generated-At is not RFC3339: {generated_header!r}: {exc}")
        if parsed_generated.tzinfo is None:
            fail(f"KRL X-KRL-Generated-At lacks timezone: {generated_header!r}")
        if response_headers.get("content-type") != "application/octet-stream":
            fail(f"KRL Content-Type = {response_headers.get('content-type')!r}")
        if not raw.startswith(b"SSHKRL\n\x00"):
            fail("KRL body does not start with the OpenSSH magic")
        if self.krl_last_version is not None and version < self.krl_last_version:
            fail(f"KRL version regressed: {self.krl_last_version} -> {version}")
        return status, response_headers, raw

    def expect_problem_status(self, method: str, path: str, body: object | None,
                              want_status: int, want_code: str, what: str,
                              *, device: Device | None = None,
                              token: str | None = None,
                              idempotency_key: str | None = None) -> dict:
        status, parsed, raw = self.json_request(
            method, path, body=body, device=device, token=token,
            idempotency_key=idempotency_key,
        )
        return self.expect_problem(status, parsed, raw, want_status, want_code, what)

    # ------------------------------------------------------------ enrollment --
    def create_devices(self):
        self.revoked_device = self.new_device(
            "revoked_device", REVOKED_DEVICE, "win-revoked-01", "WINDOWS",
            "WINDOWS_GUI", SUBJECT_ALICE, SUBJECT_ALICE_ACCOUNT, True,
        )
        self.observer_device = self.new_device(
            "observer_device", OBSERVER_DEVICE, "win-observer-01", "WINDOWS",
            "WINDOWS_GUI", SUBJECT_ALICE, SUBJECT_ALICE_ACCOUNT, True,
        )
        for device in (self.revoked_device, self.observer_device):
            self.enroll(device)

    # ------------------------------------------------------------ issuance ----
    def new_standard_request(self, label: str, device: Device, approver: Device,
                             *, ttl_seconds: int = 300) -> IssuedRequest:
        key_path = self.new_ssh_key(label)
        body = self.make_cert_body(
            device, key_path, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "DIRECT", "ssh", "DECLARED", approver_uuid=approver.uuid,
        )
        body["ttl_seconds"] = ttl_seconds
        return self.create_request_with_key(label, device, body, key_path)

    def approve_and_issue(self, req: IssuedRequest, approver: Device) -> dict:
        status, parsed, raw = self.decide(req.request_id, approver, 0)
        if status != 200 or parsed.get("status") != "ISSUED" or parsed.get("certificate_ready") is not True:
            fail(f"{req.label}: approval did not issue: HTTP {status} "
                 f"{raw[:400].decode('utf-8', 'replace')}")
        certificate = self.get_status(req.request_id, req.device).get("certificate")
        if not isinstance(certificate, dict):
            fail(f"{req.label}: issued status missing certificate")
        self.verify_and_store_certificate(req, certificate)
        return certificate

    def verify_and_store_certificate(self, req: IssuedRequest, certificate: dict):
        self.verify_certificate(req, certificate)
        req.certificate = certificate
        req.cert_path.write_text(certificate["certificate"].strip() + "\n", encoding="utf-8")
        os.chmod(req.cert_path, 0o644)

    def wait_for_status(self, request_id: str, reader: Device,
                        wanted: set[str], timeout: float = 30) -> dict:
        deadline = time.monotonic() + timeout
        last: dict = {}
        while time.monotonic() < deadline:
            last = self.get_status(request_id, reader)
            status = last.get("status")
            if status in wanted:
                return last
            if status in {"ISSUED", "DENIED", "EXPIRED", "CANCELLED", "FAILED"}:
                fail(f"request {request_id}: terminal status {status}, wanted {sorted(wanted)}")
            time.sleep(0.2)
        fail(f"request {request_id} did not reach {sorted(wanted)}: {last}")

    def issue_break_glass(self, device: Device, approver: Device, entitlement_id: str,
                          label: str) -> IssuedRequest:
        key_path = self.new_ssh_key(label)
        body = self.make_cert_body(
            device, key_path, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "DIRECT", "ssh", "DECLARED", approver_uuid=approver.uuid,
        )
        body["certificate_purpose"] = "BREAK_GLASS_CACHE"
        body["break_glass_entitlement_id"] = entitlement_id
        req = self.create_request_with_key(label, device, body, key_path)
        status = self.wait_for_status(req.request_id, device, {"ISSUED"})
        certificate = status.get("certificate")
        if not isinstance(certificate, dict):
            fail(f"{label}: BreakGlass issuance missing certificate")
        if certificate.get("certificate_purpose") != "BREAK_GLASS_CACHE":
            fail(f"{label}: certificate_purpose = {certificate.get('certificate_purpose')!r}")
        if certificate.get("break_glass_entitlement_id") != entitlement_id:
            fail(f"{label}: break_glass_entitlement_id mismatch")
        self.verify_and_store_certificate(req, certificate)
        return req

    def create_break_glass_entitlement(self, observer: Device) -> str:
        now = self.clock.now_epoch()
        body = {
            "subject_uuid": SUBJECT_ALICE,
            "target_uuids": [TARGET_DEVICE],
            "ttl_seconds": 3600,
            "not_before": self.iso_epoch(now - 60),
            "not_after": self.iso_epoch(now + 3600),
            "approved_by": "alice.admin@corp.example.com",
            "reason": "Regional CA outage contingency - T151 trust lifecycle",
        }
        status, parsed, raw = self.json_request(
            "POST", "/v1/break-glass/entitlements", body=body,
            device=observer, token=self.admin_token(),
            idempotency_key=self.idem("t151-bg-entitlement"),
        )
        if status != 201:
            fail(f"create BreakGlass entitlement: HTTP {status}: "
                 f"{raw[:400].decode('utf-8', 'replace')}")
        ent_id = parsed.get("entitlement_id")
        if not ent_id or parsed.get("status") != "ACTIVE":
            fail(f"unexpected BreakGlass entitlement response: {parsed}")
        return str(ent_id)

    # ---------------------------------------------------------- revocation -----
    def revoke_device_request(self, device_uuid: str, observer: Device, token: str,
                              idempotency_key: str, reason: str) -> tuple[int, dict, bytes]:
        return self.json_request(
            "POST", f"/v1/devices/{device_uuid}/revoke",
            body={
                "reason": reason,
                "revoke_certificates": True,
                "revoke_approval_capability": True,
                "clear_break_glass_cache": True,
            },
            device=observer, token=token, idempotency_key=idempotency_key,
        )

    def expect_tls_rejected(self, device: Device, token: str, what: str):
        rejected = False
        try:
            self.request("GET", "/v1/ca/public-keys", device=device, token=token)
        except (ssl.SSLError, OSError, http.client.HTTPException):
            rejected = True
        if not rejected:
            fail(f"{what}: revoked mTLS client certificate was not rejected at the TLS boundary")

    def parse_krl_with_ssh_keygen(self, krl_path: Path, serials: list[str],
                                  cert_paths: dict[str, Path]):
        proc = subprocess.run(
            ["ssh-keygen", "-Q", "-l", "-f", str(krl_path)],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            fail(f"ssh-keygen -Q -l rejected KRL: {proc.stderr[-400:]}")
        listing = proc.stdout
        for serial in serials:
            if f"serial: {serial}" not in listing:
                fail(f"KRL listing missing serial {serial}: {listing}")
        for serial, cert_path in cert_paths.items():
            proc = subprocess.run(
                ["ssh-keygen", "-Q", "-f", str(krl_path), str(cert_path)],
                capture_output=True, text=True, timeout=30,
            )
            if proc.returncode == 0 or "REVOKED" not in (proc.stdout + proc.stderr).upper():
                fail(f"ssh-keygen did not report serial {serial} as REVOKED: "
                     f"rc={proc.returncode} out={proc.stdout} err={proc.stderr}")

    def install_krl_on_target(self, krl_path: Path):
        self.runner.run("cp", str(krl_path), "target-sshd:/etc/ssh/revoked_keys")
        self.runner.run("exec", "-T", "target-sshd", "chmod", "644", "/etc/ssh/revoked_keys")
        self.runner.run("restart", "target-sshd")
        self.wait_keyscan(self.target_port, "target")

    def ssh_cert_login_must_fail(self, req: IssuedRequest, alias: str, what: str):
        config = self.write_ssh_config(
            req.label + "-must-fail", key_path=req.key_path,
            cert_path=req.cert_path, target_alias=alias,
        )
        try:
            self.ssh_login_must_fail(config, alias)
        except E2EError as exc:
            fail(f"{what}: {exc}")

    # ---------------------------------------------------------- scenarios -----
    def scenario_revocation_krl(self):
        revoked = self.revoked_device
        observer = self.observer_device
        self.register_secret(revoked.device_token)
        self.register_secret(observer.device_token)

        entitlement_id = self.create_break_glass_entitlement(observer)

        # Issued standard certificate for the device that will be revoked.
        initial_req = self.new_standard_request("t151_initial", revoked, observer)
        initial_cert = self.approve_and_issue(initial_req, observer)
        initial_serial = str(initial_cert["serial"])
        self.issued_serials[initial_serial] = {
            "request_id": initial_req.request_id,
            "purpose": "STANDARD",
            "cert_path": initial_req.cert_path,
            "label": initial_req.label,
        }
        self.issued_request_ids.append(initial_req.request_id)
        self.certificate_login(initial_req, "target-direct", "PRE_REVOKE_LOGIN_OK")

        # A valid observer certificate proves sshd still accepts non-revoked
        # certificates after the KRL is installed.
        valid_req = self.new_standard_request("t151_valid_observer", observer, observer, ttl_seconds=900)
        valid_cert = self.approve_and_issue(valid_req, observer)
        self.issued_request_ids.append(valid_req.request_id)
        self.certificate_login(valid_req, "target-direct", "VALID_PRE_SYNC_LOGIN_OK")

        # Real BreakGlass cache certificate issued under an active entitlement.
        bg_req = self.issue_break_glass(revoked, observer, entitlement_id, "t151_breakglass")
        bg_cert = bg_req.certificate
        bg_serial = str(bg_cert["serial"])
        self.break_glass_request_id = bg_req.request_id
        self.issued_serials[bg_serial] = {
            "request_id": bg_req.request_id,
            "purpose": "BREAK_GLASS_CACHE",
            "cert_path": bg_req.cert_path,
            "label": bg_req.label,
        }
        self.issued_request_ids.append(bg_req.request_id)

        # A pending request that will be approved only after revocation; it must
        # fail closed at issuance.
        pending_req = self.new_standard_request("t151_pending_after_revoke", revoked, observer)
        self.failed_request_ids.append(pending_req.request_id)

        # Concurrent issuance/renewal race against device revocation.
        race_requests = [
            self.new_standard_request(f"t151_race_{i}", revoked, observer)
            for i in range(4)
        ]

        # Baseline KRL before any revocation: headers, ETag/304 and wrong ETag.
        status, headers, body = self.fetch_krl(observer, expect_status=200)
        base_etag = headers["etag"]
        base_version = int(headers["x-krl-version"])
        self.krl_last_version = base_version
        self.krl_last_etag = base_etag
        self.krl_last_body = body
        status, _, empty = self.fetch_krl(observer, if_none_match=base_etag, expect_status=304)
        if empty:
            fail("KRL 304 baseline had a body")
        status, headers2, body2 = self.fetch_krl(observer, if_none_match='"krl-wrong"', expect_status=200)
        if headers2["etag"] != base_etag or body2 != body:
            fail("KRL request with a wrong ETag changed the response")
        log("baseline KRL ETag/304/X-KRL-* headers passed")

        # Race the initial revocation against approvals of the prepared
        # requests. Every request outcome must be ISSUED (serial queued by the
        # revocation or present in the KRL) or FAILED without a certificate.
        admin_token = self.admin_token()
        revoke_key = self.idem("t151-revoke-device")
        revoke_reason = "device stolen - T151 trust lifecycle"
        start = threading.Event()
        results: dict[str, dict] = {}
        errors: list[BaseException] = []

        def revoke_worker():
            try:
                start.wait(timeout=10)
                status, parsed, raw = self.revoke_device_request(
                    revoked.uuid, observer, admin_token, revoke_key, revoke_reason,
                )
                results["revoke"] = {"status": status, "parsed": parsed, "raw": raw}
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        def approve_worker(req: IssuedRequest):
            try:
                start.wait(timeout=10)
                status, parsed, raw = self.decide(req.request_id, observer, 0)
                results[req.request_id] = {"status": status, "parsed": parsed, "raw": raw}
            except BaseException as exc:  # pragma: no cover - surfaced below
                errors.append(exc)

        threads = [threading.Thread(target=revoke_worker)]
        threads.extend(threading.Thread(target=approve_worker, args=(req,)) for req in race_requests)
        for thread in threads:
            thread.start()
        start.set()
        for thread in threads:
            thread.join(timeout=60)
        if errors:
            fail(f"revocation race worker failed: {errors[0]}")
        revoke_result = results.get("revoke")
        if revoke_result is None:
            fail("revocation race worker did not return a result")
        if revoke_result["status"] != 202:
            fail(f"device revoke returned HTTP {revoke_result['status']}: "
                 f"{revoke_result['raw'][:400].decode('utf-8', 'replace')}")
        revoke_body = revoke_result["parsed"]
        if (revoke_body.get("device_uuid") != REVOKED_DEVICE or
                revoke_body.get("approval_capable") is not False):
            fail(f"device revoke response wrong: {revoke_body}")
        if not revoke_body.get("revoked_at"):
            fail(f"device revoke response missing revoked_at: {revoke_body}")

        race_issued_serials: list[str] = []
        race_failed_ids: list[str] = []
        race_issued_ids: list[str] = []
        for req in race_requests:
            worker = results.get(req.request_id)
            if worker is None:
                fail(f"race approval {req.label} did not return")
            if worker["status"] != 200:
                fail(f"race approval {req.label}: HTTP {worker['status']}: "
                     f"{worker['raw'][:400].decode('utf-8', 'replace')}")
            final_status = self.get_status(req.request_id, observer)
            state = final_status.get("status")
            if state == "ISSUED":
                certificate = final_status.get("certificate")
                if not isinstance(certificate, dict):
                    fail(f"race request {req.label} ISSUED without certificate")
                self.verify_and_store_certificate(req, certificate)
                serial = str(certificate["serial"])
                race_issued_serials.append(serial)
                race_issued_ids.append(req.request_id)
                self.issued_serials[serial] = {
                    "request_id": req.request_id,
                    "purpose": "STANDARD",
                    "cert_path": req.cert_path,
                    "label": req.label,
                }
                self.issued_request_ids.append(req.request_id)
            elif state == "FAILED":
                if final_status.get("certificate") is not None:
                    fail(f"race request {req.label} FAILED with a certificate")
                failure = final_status.get("failure") or {}
                if failure.get("code") != "INTERNAL_ERROR" or failure.get("retryable") is not False:
                    fail(f"race request {req.label} failure wrong: {failure}")
                race_failed_ids.append(req.request_id)
                self.failed_request_ids.append(req.request_id)
            else:
                fail(f"race request {req.label} unexpected final status {state}: {final_status}")
        log(f"revocation/issuance race passed (issued={len(race_issued_serials)}, "
            f"fail-closed={len(race_failed_ids)})")

        # The original revocation counted every certificate it saw as issued;
        # no in-flight issuance can appear after it without being queued.
        expected_revoked = 1 + 1 + len(race_issued_serials)
        if revoke_body.get("certificates_revoked") != expected_revoked:
            fail(f"revocation certificates_revoked = {revoke_body.get('certificates_revoked')}, "
                 f"want {expected_revoked}")
        if revoke_body.get("krl_version_pending") is not True:
            fail("revocation did not report krl_version_pending=true")

        # Approving the pre-existing pending request after revocation must fail
        # closed at issuance and never produce a certificate.
        status, parsed, raw = self.decide(pending_req.request_id, observer, 0)
        if status != 200:
            fail(f"pending request decision after revocation: HTTP {status}: "
                 f"{raw[:400].decode('utf-8', 'replace')}")
        if parsed.get("certificate_ready") is True:
            fail(f"pending request was issued after device revocation: {parsed}")
        pending_final = self.get_status(pending_req.request_id, observer)
        if (pending_final.get("status") != "FAILED" or
                pending_final.get("certificate") is not None):
            fail(f"pending request after revocation = {pending_final}, want FAILED/no certificate")
        failure = pending_final.get("failure") or {}
        if failure.get("code") != "INTERNAL_ERROR" or failure.get("retryable") is not False:
            fail(f"pending request failure wrong: {failure}")

        # Idempotent same-key retry replays the original response; a new key
        # repeats the revocation without new work or duplicate events.
        status, replay, raw = self.revoke_device_request(
            revoked.uuid, observer, admin_token, revoke_key, revoke_reason,
        )
        if status != 202 or replay != revoke_body:
            fail(f"same-key revocation replay mismatch: HTTP {status} {replay}")
        status, repeated, raw = self.revoke_device_request(
            revoked.uuid, observer, admin_token, self.idem("t151-revoke-repeat"), revoke_reason,
        )
        if status != 202:
            fail(f"repeat revocation returned HTTP {status}: {raw[:300].decode('utf-8', 'replace')}")
        if (not self.same_timestamp(repeated.get("revoked_at"), revoke_body.get("revoked_at")) or
                repeated.get("certificates_revoked") != 0 or
                repeated.get("krl_version_pending") is not False):
            fail(f"repeat revocation was not a no-op: {repeated}")

        # Device status + lifecycle event stream are observable to the admin.
        status, device_status, raw = self.json_request(
            "GET", f"/v1/devices/{REVOKED_DEVICE}", device=observer, token=admin_token,
        )
        if status != 200:
            fail(f"admin device status: HTTP {status}: {raw[:300].decode('utf-8', 'replace')}")
        if (device_status.get("approval_capable") is not False or
                not device_status.get("revoked_at") or
                not device_status.get("approval_revoked_at") or
                device_status.get("revocation_reason") != revoke_reason):
            fail(f"revoked device status fields wrong: {device_status}")
        status, events, raw = self.json_request(
            "GET", f"/v1/devices/{REVOKED_DEVICE}/events?limit=50",
            device=observer, token=admin_token,
        )
        if status != 200:
            fail(f"admin device events: HTTP {status}: {raw[:300].decode('utf-8', 'replace')}")
        revoked_events = [item for item in events.get("items", [])
                          if item.get("EventType") == "DEVICE_REVOKED"]
        if len(revoked_events) != 1:
            fail(f"DEVICE_REVOKED events = {len(revoked_events)}, want 1: {events}")
        event = revoked_events[0]
        if (event.get("Actor") != "admin@corp.example.com" or
                event.get("Reason") != revoke_reason):
            fail(f"DEVICE_REVOKED actor/reason wrong: {event}")
        details = event.get("Details") or {}
        if details.get("approval_capable") is not False:
            fail(f"DEVICE_REVOKED details missing approval_capable=false: {details}")

        # Revoked device mTLS/token: handshake with revoked cert fails; old
        # token with another cert fails; a DB-revocation check fails even when
        # the token is bound to a valid (observer) certificate fingerprint.
        self.expect_tls_rejected(revoked, revoked.device_token, "revoked device")
        self.expect_problem_status(
            "GET", "/v1/ca/public-keys", None, 401, "UNAUTHENTICATED",
            "revoked device token with observer certificate",
            device=observer, token=revoked.device_token,
        )
        db_revoked_token = self.device_token_for(revoked.uuid, observer.cert_fingerprint)
        self.expect_problem_status(
            "GET", "/v1/ca/public-keys", None, 401, "UNAUTHENTICATED",
            "revoked device DB check with valid mTLS",
            device=observer, token=db_revoked_token,
        )

        # BreakGlass cache was cleared and its serial queued by device revoke:
        # revoking the entitlement now reports zero newly revoked cache certs.
        status, ent_revoke, raw = self.json_request(
            "POST", f"/v1/break-glass/entitlements/{entitlement_id}/revoke",
            body={"reason": "Primary CA restored after device revocation"},
            device=observer, token=admin_token,
            idempotency_key=self.idem("t151-bg-ent-revoke"),
        )
        if status != 200:
            fail(f"revoke BreakGlass entitlement: HTTP {status}: "
                 f"{raw[:400].decode('utf-8', 'replace')}")
        if ent_revoke.get("revoked_cache_certificates") != 0:
            fail(f"BreakGlass cache was not cleared by device revocation: {ent_revoke}")
        if (ent_revoke.get("entitlement") or {}).get("status") != "REVOKED":
            fail(f"entitlement status not REVOKED: {ent_revoke}")

        # KRL changed: conditional request with old ETag returns 200 + new ETag.
        pending_serials = [initial_serial, bg_serial] + race_issued_serials
        status, headers, body = self.fetch_krl(observer, if_none_match=base_etag, expect_status=200)
        new_etag = headers["etag"]
        new_version = int(headers["x-krl-version"])
        if new_etag == base_etag or new_version <= self.krl_last_version:
            fail(f"KRL did not change after revocation: {base_etag}/{self.krl_last_version} -> "
                 f"{new_etag}/{new_version}")
        if body == self.krl_last_body:
            fail("KRL bytes did not change after revocation")
        self.krl_last_version = new_version
        self.krl_last_etag = new_etag
        self.krl_last_body = body
        self.fetch_krl(observer, if_none_match=new_etag, expect_status=304)
        status, headers_wrong, body_wrong = self.fetch_krl(
            observer, if_none_match='"krl-wrong-after"', expect_status=200,
        )
        if headers_wrong["etag"] != new_etag or body_wrong != body:
            fail("KRL wrong-ETag response changed after revocation")

        krl_path = self.tmp / "target-krl"
        krl_path.write_bytes(body)
        os.chmod(krl_path, 0o600)
        cert_paths = {serial: info["cert_path"] for serial, info in self.issued_serials.items()}
        self.parse_krl_with_ssh_keygen(krl_path, pending_serials, cert_paths)
        log(f"KRL changed after revocation (version {base_version} -> {new_version}, "
            f"{len(cert_paths)} revoked serials parsed by ssh-keygen)")

        # Before KRL sync the target still accepts the revoked certificate;
        # after installing the KRL and reloading sshd it must reject it, while a
        # non-revoked certificate still authenticates.
        self.certificate_login(initial_req, "target-direct", "PRE_SYNC_STALE_LOGIN_OK")
        self.install_krl_on_target(krl_path)
        self.ssh_cert_login_must_fail(initial_req, "target-direct",
                                      "Target sshd accepted a revoked certificate after KRL sync")
        self.certificate_login(valid_req, "target-direct", "POST_SYNC_VALID_LOGIN_OK")
        try:
            target_logs = self.runner.run("logs", "--no-color", "--tail=100", "target-sshd")
            log_text = (target_logs.stdout or "") + (target_logs.stderr or "")
            if "revoked" in log_text.lower():
                log("Target sshd refused the revoked certificate (revoked key evidence logged)")
        except Exception:
            pass
        log("KRL ETag/304, ssh-keygen -Q and real Target sshd revoked-certificate rejection passed")

        self.initial_req = initial_req
        self.valid_req = valid_req
        self.bg_req = bg_req

    def contraction_gate(self, *, observed_versions: dict[str, int],
                         phase1_watermark: int | None = None,
                         grace_ends_at: float | None = None,
                         grace_floor: float | None = None,
                         now_epoch: float | None = None):
        """External rotation drill gate: refuse contraction unless every node
        has applied the phase-1 bundle and the deprecation grace floor elapsed.
        """
        problems: list[str] = []
        if phase1_watermark is not None:
            stale = sorted(name for name, version in observed_versions.items()
                           if version < phase1_watermark)
            if stale:
                problems.append(
                    f"clients not converged on bundle >= {phase1_watermark}: "
                    + ", ".join(f"{name}={observed_versions[name]}" for name in stale)
                )
        if grace_ends_at is not None:
            if grace_floor is not None and grace_ends_at < grace_floor:
                problems.append(
                    f"grace_period_ends_at {self.iso_epoch(grace_ends_at)} is before floor "
                    f"{self.iso_epoch(grace_floor)}"
                )
            if now_epoch is not None and now_epoch < grace_ends_at:
                problems.append(
                    f"grace period still active until {self.iso_epoch(grace_ends_at)}"
                )
        if problems:
            raise E2EError("contraction gate refused: " + "; ".join(problems))

    def expect_contraction_refused(self, what: str, **kwargs) -> str:
        try:
            self.contraction_gate(**kwargs)
        except E2EError as exc:
            message = str(exc)
            if "contraction gate refused" not in message:
                fail(f"{what}: unexpected contraction gate error: {message}")
            return message
        fail(f"{what}: contraction gate unexpectedly allowed the transition")

    def bundle_key(self, bundle: dict, key_id: str) -> dict:
        for key in bundle.get("keys", []):
            if key.get("key_id") == key_id:
                return key
        fail(f"bundle missing CA key {key_id}: {bundle.get('keys')}")

    def assert_bundle_unchanged(self, device: Device, etag: str, what: str):
        status, _, _ = self.fetch_bundle(device, if_none_match=etag, expect_status=304)
        if status != 304:
            fail(f"{what}: bundle changed when it must not have")

    def install_target_trust_set(self, public_key_lines: list[str]):
        trust_path = self.tmp / "target-trusted-user-ca-keys"
        trust_path.write_text("\n".join(public_key_lines) + "\n", encoding="utf-8")
        os.chmod(trust_path, 0o644)
        self.runner.run("cp", str(trust_path), "target-sshd:/etc/ssh/trusted_user_ca_keys")
        self.runner.run(
            "exec", "-T", "target-sshd", "sh", "-c",
            "sed -i 's|^TrustedUserCAKeys .*|TrustedUserCAKeys /etc/ssh/trusted_user_ca_keys|' "
            "/etc/ssh/sshd_config && chmod 644 /etc/ssh/trusted_user_ca_keys",
        )
        self.runner.run("restart", "target-sshd")
        self.wait_keyscan(self.target_port, "target")

    def scenario_rotation(self):
        observer = self.observer_device
        max_ttl = self.compose_env_int("SSHCA_MAX_TTL_SECONDS", 3600)
        skew = self.compose_env_int("SSHCA_CLOCK_SKEW_SECONDS", 30)
        grace_span = max_ttl + skew
        client_versions: dict[str, int] = {}

        # Baseline bundle and conditional/wrong-ETag checks.
        status, headers, bundle = self.fetch_bundle(observer, expect_status=200)
        base_version = bundle["bundle_version"]
        base_etag = headers["etag"]
        old_key = self.bundle_key(bundle, OLD_CA_KEY_ID)
        if old_key.get("status") != "ACTIVE":
            fail(f"baseline CA key {OLD_CA_KEY_ID} is not ACTIVE: {old_key}")
        client_versions = {"target-a": base_version, "target-b": base_version}
        self.fetch_bundle(observer, if_none_match=base_etag, expect_status=304)
        status, wrong_headers, _ = self.fetch_bundle(
            observer, if_none_match='"bundle-wrong"', expect_status=200,
        )
        if wrong_headers["etag"] != base_etag:
            fail("bundle wrong-ETag request returned a different ETag")
        log(f"baseline bundle v{base_version} ETag/304/ACTIVE invariant passed")

        # Aborted candidate: add a second ACTIVE key, then roll back before any
        # deprecation by revoking the candidate while the old key stays ACTIVE.
        aborted_pub = self.ca_public_key("t151-aborted-ca")
        proc = self.ca_admin(
            "key", "add", "--key-id", ABORTED_CA_KEY_ID,
            "--public-key", aborted_pub, "--reason", "t151 rollback candidate",
            "--actor", "t151-drill",
        )
        if "status: ACTIVE" not in proc.stdout:
            fail(f"key add did not report ACTIVE: {proc.stdout}")
        status, headers, bundle = self.fetch_bundle(observer, if_none_match=base_etag, expect_status=200)
        if bundle["bundle_version"] <= base_version:
            fail("bundle_version did not increase after adding candidate key")
        if (self.bundle_key(bundle, OLD_CA_KEY_ID).get("status") != "ACTIVE" or
                self.bundle_key(bundle, ABORTED_CA_KEY_ID).get("status") != "ACTIVE"):
            fail(f"phase-1 candidate bundle statuses wrong: {bundle['keys']}")
        candidate_version = bundle["bundle_version"]
        candidate_etag = headers["etag"]
        client_versions = {"target-a": candidate_version, "target-b": candidate_version}
        proc = self.ca_admin(
            "key", "revoke", "--key-id", ABORTED_CA_KEY_ID,
            "--reason", "rotation aborted before cutover", "--actor", "t151-drill",
        )
        status, headers, bundle = self.fetch_bundle(observer, if_none_match=candidate_etag, expect_status=200)
        if bundle["bundle_version"] <= candidate_version:
            fail("bundle_version did not increase after rollback revocation")
        if (self.bundle_key(bundle, OLD_CA_KEY_ID).get("status") != "ACTIVE" or
                self.bundle_key(bundle, ABORTED_CA_KEY_ID).get("status") != "REVOKED"):
            fail(f"rollback bundle statuses wrong: {bundle['keys']}")
        revoked_aborted = self.bundle_key(bundle, ABORTED_CA_KEY_ID)
        if not revoked_aborted.get("revoked_at") or not revoked_aborted.get("revocation_reason"):
            fail(f"REVOKED candidate missing contract fields: {revoked_aborted}")
        current_etag = headers["etag"]
        # Old signer certificate remains usable after rolling back the candidate.
        self.certificate_login(self.valid_req, "target-direct", "ROLLBACK_OLD_KEY_LOGIN_OK")
        log("rollback-before-cutover drill passed (candidate REVOKED, old key ACTIVE)")

        # Negative: revoking the last ACTIVE key fails closed and leaves no
        # partial bundle/state change.
        proc = self.ca_admin(
            "key", "revoke", "--key-id", OLD_CA_KEY_ID,
            "--reason", "must be refused", "--actor", "t151-drill",
            expect_success=False,
        )
        if proc.returncode == 0 or "last ACTIVE" not in (proc.stderr + proc.stdout):
            fail(f"last-ACTIVE revoke unexpectedly succeeded or wrong error: rc={proc.returncode} "
                 f"{proc.stderr}{proc.stdout}")
        self.assert_bundle_unchanged(observer, current_etag, "after rejected last-ACTIVE revoke")
        # Negative: deprecating a REVOKED key is an invalid state transition.
        proc = self.ca_admin(
            "key", "deprecate", "--key-id", ABORTED_CA_KEY_ID,
            "--replaced-by-key-id", OLD_CA_KEY_ID, "--actor", "t151-drill",
            expect_success=False,
        )
        if proc.returncode == 0 or "REVOKED -> DEPRECATED" not in (proc.stderr + proc.stdout):
            fail(f"REVOKED -> DEPRECATED unexpectedly succeeded: rc={proc.returncode} "
                 f"{proc.stderr}{proc.stdout}")
        self.assert_bundle_unchanged(observer, current_etag, "after rejected state transition")

        # Phase 1: parallel trust — old ACTIVE + new ACTIVE.
        rotation_pub = self.ca_public_key("t151-rotation-ca")
        proc = self.ca_admin(
            "key", "add", "--key-id", ROTATION_CA_KEY_ID,
            "--public-key", rotation_pub, "--reason", "t151 rotation new key",
            "--actor", "t151-drill",
        )
        if "status: ACTIVE" not in proc.stdout:
            fail(f"rotation key add did not report ACTIVE: {proc.stdout}")
        previous_version = self.bundle_last_version or 0
        status, headers, bundle = self.fetch_bundle(observer, if_none_match=current_etag, expect_status=200)
        current_etag = headers["etag"]
        if bundle["bundle_version"] <= previous_version:
            fail("phase 1 did not advance bundle_version monotonically")
        if (self.bundle_key(bundle, OLD_CA_KEY_ID).get("status") != "ACTIVE" or
                self.bundle_key(bundle, ROTATION_CA_KEY_ID).get("status") != "ACTIVE"):
            fail(f"phase 1 statuses wrong: {bundle['keys']}")
        phase1_version = bundle["bundle_version"]
        phase1_watermark = phase1_version
        log(f"phase 1 parallel trust passed (bundle v{phase1_version}, two ACTIVE keys)")

        # Convergence before contraction: one node lagging must refuse contraction
        # and leave CA state untouched.
        observed = {"target-a": phase1_version, "target-b": client_versions["target-b"]}
        refusal = self.expect_contraction_refused(
            "stale client", observed_versions=observed, phase1_watermark=phase1_watermark,
        )
        if "target-b" not in refusal:
            fail(f"contraction refusal did not identify stale client: {refusal}")
        self.assert_bundle_unchanged(observer, current_etag, "after refused stale-client contraction")
        # Simulate target-b fetching the phase-1 bundle watermark.
        observed["target-b"] = self.fetch_bundle(observer)[2]["bundle_version"]
        client_versions = observed
        self.contraction_gate(observed_versions=observed, phase1_watermark=phase1_watermark)

        # Grace/TTL boundary: grace below deprecated_at + max TTL + skew fails
        # closed with no bundle change.
        now_epoch = int(self.clock.now_epoch())
        short_deprecated = self.iso_epoch(now_epoch)
        short_grace = self.iso_epoch(now_epoch + grace_span - 1)
        proc = self.ca_admin(
            "key", "deprecate", "--key-id", OLD_CA_KEY_ID,
            "--replaced-by-key-id", ROTATION_CA_KEY_ID,
            "--deprecated-at", short_deprecated,
            "--grace-period-ends-at", short_grace,
            "--reason", "short grace must fail", "--actor", "t151-drill",
            expect_success=False,
        )
        if proc.returncode == 0 or "grace" not in (proc.stderr + proc.stdout).lower():
            fail(f"short grace unexpectedly succeeded or wrong error: rc={proc.returncode} "
                 f"{proc.stderr}{proc.stdout}")
        self.assert_bundle_unchanged(observer, current_etag, "after rejected short grace")

        # Phase 2: switch signing — old DEPRECATED, new ACTIVE. The drill uses
        # explicit deterministic timestamps: deprecated_at is far enough in the
        # past that an exact floor grace period has already elapsed, avoiding a
        # wall-clock wait while still exercising the floor and stage gates.
        grace_epoch = now_epoch - 60
        deprecated_epoch = grace_epoch - grace_span
        proc = self.ca_admin(
            "key", "deprecate", "--key-id", OLD_CA_KEY_ID,
            "--replaced-by-key-id", ROTATION_CA_KEY_ID,
            "--deprecated-at", self.iso_epoch(deprecated_epoch),
            "--grace-period-ends-at", self.iso_epoch(grace_epoch),
            "--reason", "t151 rotation cutover", "--actor", "t151-drill",
        )
        if "DEPRECATED" not in proc.stdout:
            fail(f"key deprecate did not report DEPRECATED: {proc.stdout}")
        status, headers, bundle = self.fetch_bundle(observer, if_none_match=current_etag, expect_status=200)
        current_etag = headers["etag"]
        old_bundle_key = self.bundle_key(bundle, OLD_CA_KEY_ID)
        new_bundle_key = self.bundle_key(bundle, ROTATION_CA_KEY_ID)
        if old_bundle_key.get("status") != "DEPRECATED" or new_bundle_key.get("status") != "ACTIVE":
            fail(f"phase 2 statuses wrong: {bundle['keys']}")
        if old_bundle_key.get("replaced_by_key_id") != ROTATION_CA_KEY_ID:
            fail(f"phase 2 replaced_by_key_id wrong: {old_bundle_key}")
        try:
            deprecated_dt = datetime.datetime.fromisoformat(
                old_bundle_key["deprecated_at"].replace("Z", "+00:00")
            )
            grace_dt = datetime.datetime.fromisoformat(
                old_bundle_key["grace_period_ends_at"].replace("Z", "+00:00")
            )
        except Exception as exc:
            fail(f"phase 2 timestamps missing/invalid: {old_bundle_key}: {exc}")
        if (grace_dt - deprecated_dt).total_seconds() < grace_span:
            fail(f"grace period shorter than max TTL + skew: {old_bundle_key}")
        # KRL safety: rotation bundle changes do not bump/alter the KRL.
        self.fetch_krl(observer, if_none_match=self.krl_last_etag, expect_status=304)
        log(f"phase 2 cutover passed (bundle v{bundle['bundle_version']}, old DEPRECATED, "
            f"grace={int((grace_dt - deprecated_dt).total_seconds())}s >= {grace_span}s)")

        # Rollback after deprecation fails closed: revoking/deprecating the only
        # ACTIVE key must not leave the bundle without an ACTIVE key.
        proc = self.ca_admin(
            "key", "revoke", "--key-id", ROTATION_CA_KEY_ID,
            "--reason", "rollback after deprecation must fail", "--actor", "t151-drill",
            expect_success=False,
        )
        if proc.returncode == 0 or "last ACTIVE" not in (proc.stderr + proc.stdout):
            fail(f"post-deprecation last-ACTIVE revoke unexpectedly succeeded: rc={proc.returncode} "
                 f"{proc.stderr}{proc.stdout}")
        self.assert_bundle_unchanged(observer, current_etag, "after post-deprecation rollback refusal")
        proc = self.ca_admin(
            "key", "deprecate", "--key-id", ROTATION_CA_KEY_ID,
            "--replaced-by-key-id", OLD_CA_KEY_ID, "--actor", "t151-drill",
            expect_success=False,
        )
        if proc.returncode == 0 or "last ACTIVE" not in (proc.stderr + proc.stdout):
            fail(f"post-deprecation last-ACTIVE deprecate unexpectedly succeeded: rc={proc.returncode} "
                 f"{proc.stderr}{proc.stdout}")
        self.assert_bundle_unchanged(observer, current_etag, "after post-deprecation deprecate refusal")

        # Phase 3: natural expiry — grace floor elapsed. The gate rejects an
        # unelapsed grace and a stale client; current state passes both.
        now_epoch = int(self.clock.now_epoch())
        grace_epoch = int(grace_dt.timestamp())
        deprecated_epoch = int(deprecated_dt.timestamp())
        grace_floor = deprecated_epoch + grace_span
        self.expect_contraction_refused(
            "grace not elapsed",
            observed_versions=client_versions, phase1_watermark=phase1_watermark,
            grace_ends_at=now_epoch + 3600, grace_floor=grace_floor, now_epoch=now_epoch,
        )
        self.contraction_gate(
            observed_versions=client_versions, phase1_watermark=phase1_watermark,
            grace_ends_at=grace_epoch, grace_floor=grace_floor, now_epoch=now_epoch,
        )
        if now_epoch < grace_epoch:
            fail(f"phase 3 natural expiry not reached: now={now_epoch} grace={grace_epoch}")
        log("phase 3 natural expiry passed (grace floor elapsed, clients converged)")

        # Phase 4: contract trust — old REVOKED, new ACTIVE. KRL remains stable.
        proc = self.ca_admin(
            "key", "revoke", "--key-id", OLD_CA_KEY_ID,
            "--reason", "rotation complete - old key grace elapsed", "--actor", "t151-drill",
        )
        if "REVOKED" not in proc.stdout:
            fail(f"key revoke did not report REVOKED: {proc.stdout}")
        status, headers, bundle = self.fetch_bundle(observer, if_none_match=current_etag, expect_status=200)
        current_etag = headers["etag"]
        old_bundle_key = self.bundle_key(bundle, OLD_CA_KEY_ID)
        new_bundle_key = self.bundle_key(bundle, ROTATION_CA_KEY_ID)
        if old_bundle_key.get("status") != "REVOKED" or new_bundle_key.get("status") != "ACTIVE":
            fail(f"phase 4 statuses wrong: {bundle['keys']}")
        if not old_bundle_key.get("revoked_at") or not old_bundle_key.get("revocation_reason"):
            fail(f"phase 4 REVOKED key missing contract fields: {old_bundle_key}")
        active_keys = [key for key in bundle["keys"] if key.get("status") == "ACTIVE"]
        if len(active_keys) != 1 or active_keys[0].get("key_id") != ROTATION_CA_KEY_ID:
            fail(f"phase 4 active key set wrong: {active_keys}")
        self.fetch_krl(observer, if_none_match=self.krl_last_etag, expect_status=304)
        krl_path = self.tmp / "target-krl-after-rotation"
        krl_path.write_bytes(self.krl_last_body)
        os.chmod(krl_path, 0o600)
        self.parse_krl_with_ssh_keygen(
            krl_path,
            list(self.issued_serials.keys()),
            {serial: info["cert_path"] for serial, info in self.issued_serials.items()},
        )
        log(f"phase 4 trust contraction passed (bundle v{bundle['bundle_version']}, "
            f"old REVOKED, new ACTIVE, KRL stable)")

        # Negative: revoking the remaining last ACTIVE key fails closed.
        proc = self.ca_admin(
            "key", "revoke", "--key-id", ROTATION_CA_KEY_ID,
            "--reason", "must be refused", "--actor", "t151-drill",
            expect_success=False,
        )
        if proc.returncode == 0 or "last ACTIVE" not in (proc.stderr + proc.stdout):
            fail(f"phase 4 last-ACTIVE revoke unexpectedly succeeded: rc={proc.returncode} "
                 f"{proc.stderr}{proc.stdout}")
        self.assert_bundle_unchanged(observer, current_etag, "after phase 4 last-ACTIVE refusal")

        # Trust contraction at the real Target sshd: derive the trust set from
        # the final HTTP bundle (ACTIVE/DEPRECATED only; REVOKED removed) and
        # confirm a certificate signed by the revoked old CA key is rejected.
        trust_lines = [
            key["public_key"] for key in bundle["keys"] if key.get("status") != "REVOKED"
        ]
        if not trust_lines:
            fail("derived target trust set is empty")
        self.install_target_trust_set(trust_lines)
        self.ssh_cert_login_must_fail(self.valid_req, "target-direct",
                                      "Target sshd still trusted a REVOKED CA key after contraction")
        log("real Target sshd contraction passed (REVOKED CA key removed from trust set)")

    # ----------------------------------------------------------- audit ---------
    def assert_audit_evidence(self):
        events, raw_audit = self.export_audit()
        by_serial: dict[str, list[dict]] = {}
        by_request: dict[str, list[dict]] = {}
        for event in events:
            if event.get("RequestID"):
                by_request.setdefault(str(event["RequestID"]), []).append(event)
            if event.get("Certificate_Serial"):
                by_serial.setdefault(str(event["Certificate_Serial"]), []).append(event)
        revoked_by_serial: dict[str, list[dict]] = {}
        for serial, info in self.issued_serials.items():
            matching = [
                event for event in by_serial.get(serial, [])
                if event.get("EventType") == "CERTIFICATE_REVOKED"
            ]
            if len(matching) != 1:
                fail(f"serial {serial}: CERTIFICATE_REVOKED events = {len(matching)}, want 1")
            event = matching[0]
            if event.get("Certificate_Purpose") != info["purpose"]:
                fail(f"serial {serial}: Certificate_Purpose = {event.get('Certificate_Purpose')}, "
                     f"want {info['purpose']}")
            revoked_by_serial[serial] = matching
            issued = [
                ev for ev in by_request.get(info["request_id"], [])
                if ev.get("EventType") == "CERTIFICATE_ISSUED"
            ]
            if len(issued) != 1:
                fail(f"request {info['request_id']}: CERTIFICATE_ISSUED events = {len(issued)}, want 1")
        # Failed post-revocation issuance requests never got a certificate event.
        for request_id in self.failed_request_ids:
            req_events = by_request.get(request_id, [])
            if any(ev.get("EventType") == "CERTIFICATE_ISSUED" for ev in req_events):
                fail(f"failed request {request_id} emitted CERTIFICATE_ISSUED")
            if not any(ev.get("EventType") == "ISSUANCE_FAILED" for ev in req_events):
                fail(f"failed request {request_id} missing ISSUANCE_FAILED audit event")
        if self.break_glass_request_id:
            bg_events = by_request.get(self.break_glass_request_id, [])
            if not any(ev.get("EventType") == "CERTIFICATE_ISSUED" for ev in bg_events):
                fail("BreakGlass request missing CERTIFICATE_ISSUED audit event")
        self.assert_no_sensitive_material(raw_audit, "exported audit records")
        logs_proc = self.runner.run("logs", "--no-color", check=False)
        logs = (logs_proc.stdout or "") + (logs_proc.stderr or "")
        if not logs.strip():
            self.skip_diagnostic_logs = True
            fail("compose logs are empty; redaction scan would be vacuous")
        self.assert_no_sensitive_material(logs, "compose logs")
        log("audit evidence (CERTIFICATE_REVOKED/ISSUANCE_FAILED) and leak scan passed")

    def run(self):
        log(f"starting isolated compose project {PROJECT}")
        self.runner.run(
            "up", "-d", "--build",
            env_extra={"SSHCA_COMPOSE_POLICY_FILE": "/etc/sshca/policy-trust-lifecycle.yaml"},
        )
        self.runner.cp("ca:/run/sshca/server-ca.pem", self.server_ca)
        self.wait_ready()
        self.check_mock_idp()
        self.load_hmac_secret()
        self.prepare_known_hosts()
        self.create_devices()
        self.scenario_revocation_krl()
        self.scenario_rotation()
        self.assert_audit_evidence()


def main() -> int:
    status = 0
    leak_failed = False
    tmp: Path | None = None
    runner: ComposeRunner | None = None
    harness: TrustLifecycleHarness | None = None

    def on_signal(_signum, _frame):
        raise SystemExit(130)

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    try:
        if not COMPOSE_FILE.is_file():
            fail(f"missing {COMPOSE_FILE}")
        require_tools()
        contract_dir = resolve_contract_dir()
        check_contract_pin(contract_dir)
        allocate_ports()
        tmp = Path(tempfile.mkdtemp(prefix="sshca-trust-e2e.", dir=os.environ.get("TMPDIR", "/tmp")))
        os.chmod(tmp, 0o700)
        runner = ComposeRunner(contract_dir)
        harness = TrustLifecycleHarness(runner, tmp)
        harness.run()
        log(f"passed (project {PROJECT})")
    except SystemExit as exc:
        status = int(exc.code) if isinstance(exc.code, int) else 1
    except LeakScanError as exc:
        leak_failed = True
        sys.stderr.write(f"trust lifecycle e2e: {REDACTOR.redact(str(exc))}\n")
        status = 1
    except E2EError as exc:
        leak_failed = harness is not None and harness.skip_diagnostic_logs
        sys.stderr.write(f"trust lifecycle e2e: {REDACTOR.redact(str(exc))}\n")
        status = 1
    except Exception as exc:
        leak_failed = harness is not None and harness.skip_diagnostic_logs
        sys.stderr.write(
            f"trust lifecycle e2e: unexpected {type(exc).__name__}: "
            f"{REDACTOR.redact(str(exc))}\n"
        )
        status = 1
    finally:
        if harness is not None and harness.skip_diagnostic_logs:
            leak_failed = True
        skip_logs = leak_failed or os.environ.get("SKIP_DIAGNOSTIC_LOGS") == "1"
        if status != 0 and runner is not None:
            sys.stderr.write(
                f"trust lifecycle e2e: FAILED, collecting diagnostics for project {PROJECT}\n"
            )
            try:
                ps = runner.run("ps", "-a", check=False)
                ps_text = (ps.stdout or "") + (ps.stderr or "")
                if ps_text.strip():
                    sys.stderr.write(REDACTOR.redact(ps_text))
                    if not ps_text.endswith("\n"):
                        sys.stderr.write("\n")
            except Exception:
                pass
            if not skip_logs:
                try:
                    logs = runner.run(
                        "logs", "--no-color", "--tail=200",
                        "ca-init", "ca-bootstrap", "postgres", "mock-openbao",
                        "mock-idp", "ca", "target-sshd", "hop-sshd",
                        check=False,
                    )
                    log_text = (logs.stdout or "") + (logs.stderr or "")
                    if log_text:
                        sys.stderr.write(REDACTOR.redact(log_text))
                        if not log_text.endswith("\n"):
                            sys.stderr.write("\n")
                except Exception:
                    pass
        if runner is not None:
            if os.environ.get("SSHCA_COMPOSE_KEEP") == "1":
                sys.stderr.write(f"trust lifecycle e2e: SSHCA_COMPOSE_KEEP=1, keeping project {PROJECT}\n")
            else:
                try:
                    runner.run("down", "-v", "--remove-orphans", check=False)
                except Exception:
                    pass
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
    return status


if __name__ == "__main__":
    raise SystemExit(main())

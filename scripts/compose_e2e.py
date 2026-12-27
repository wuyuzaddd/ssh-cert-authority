#!/usr/bin/env python3
"""Core access-flow E2E tests for the S13 compose integration stack.

Runs against the real CA service, real Postgres, mock OpenBao/IdP and Linux
Target sshd (plus a TCP-only ProxyJump hop sshd from the compose `e2e` profile).
All HTTP/TLS calls verify the runtime dev server CA (no verification bypass),
all certificate requests use device mTLS certificates plus bearer tokens, and
the issued SSH user certificates are installed and used against the real sshd.

Generated keys, tokens and state stay in a 0700 temporary directory or in
memory; nothing is written into the repository and no token/key material is
printed. Response snippets, exception text and failure diagnostics pass
through one redactor; diagnostic compose logs are skipped when a leak scan
fails (or when SKIP_DIAGNOSTIC_LOGS=1). The isolated compose project and its
volumes are removed on success, failure and interrupt
(SSHCA_COMPOSE_KEEP=1 keeps them for inspection).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent.parent
COMPOSE_FILE = ROOT / "compose.yaml"
PROJECT = os.environ.get("SSHCA_COMPOSE_PROJECT", f"sshca-s13-e2e-{os.getpid()}")

SUBJECT_ALICE = "11111111-1111-4111-8111-111111111111"
SUBJECT_ALICE_ACCOUNT = "alice@corp.example.com"
SUBJECT_BOB = "12121212-1212-4212-8212-121212121212"
SUBJECT_BOB_ACCOUNT = "bob@corp.example.com"

DIRECT_INITIATOR = "30000000-0000-4000-8000-000000000001"
WINDOWS_INITIATOR = "30000000-0000-4000-8000-000000000002"
APPROVER_ALICE = "30000000-0000-4000-8000-000000000003"
APPROVER_BOB = "30000000-0000-4000-8000-000000000004"
HOP_DEVICE = "30000000-0000-4000-8000-000000000005"
TARGET_DEVICE = "30000000-0000-4000-8000-000000000006"
TWO_PERSON_TARGET = "30000000-0000-4000-8000-000000000007"
APPROVER_ALICE_ALT = "30000000-0000-4000-8000-000000000008"
UNKNOWN_HOP_DEVICE = "30000000-0000-4000-8000-000000000099"

ALL_DEVICE_UUIDS = (
    DIRECT_INITIATOR,
    WINDOWS_INITIATOR,
    APPROVER_ALICE,
    APPROVER_BOB,
    HOP_DEVICE,
    TARGET_DEVICE,
    TWO_PERSON_TARGET,
    APPROVER_ALICE_ALT,
    UNKNOWN_HOP_DEVICE,
)

INITIATOR_DECLARED_IP = "10.10.20.15"
APPROVER_DECLARED_IP = "10.10.20.21"

TARGET_HOSTNAME = "compose-target-01"
TARGET_IP = "10.10.30.8"
TWO_PERSON_TARGET_HOSTNAME = "compose-two-person-target"
TWO_PERSON_TARGET_IP = "10.10.30.9"
HOP_HOSTNAME = "compose-hop-01"
HOP_IP = "10.10.40.5"
HOP_SESSION_ID = "session-hop-0001"

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
TOKEN_PATTERN = re.compile(
    r"(?i)\b((?:enrollment|device|approver|access|refresh|idp|admin)[_ -]?token|token)"
    r"\b([\"']?\s*[:=]\s*)([\"']?)[A-Za-z0-9._~+/=-]{12,}\3"
)
JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
BEARER_PATTERN = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")
AUTH_HEADER_PATTERN = re.compile(r"(?i)authorization\s*:\s*bearer")
PRIVATE_KEY_MARKER_PATTERN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

# Patterns used both to redact printable output and to scan logs/audit output.
SENSITIVE_PATTERNS = (
    ("private key marker", PRIVATE_KEY_MARKER_PATTERN),
    ("Authorization/Bearer header", AUTH_HEADER_PATTERN),
    ("Bearer token", BEARER_PATTERN),
    ("JWT", JWT_PATTERN),
    ("token value", TOKEN_PATTERN),
)

VALID_IP_CLASSES = {"PRIVATE", "PUBLIC", "VPN", "UNKNOWN"}
VALID_IP_RESOLUTIONS = {
    "MATCH", "OBSERVED_PUBLIC_OVER_PRIVATE",
    "DECLARED_PUBLIC_OVER_OBSERVED_PRIVATE", "VPN_EGRESS_RESOLVED",
    "AMBIGUOUS", "DECLARED_ONLY",
}


def classify_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "UNKNOWN"
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        return "PRIVATE"
    return "PUBLIC"


def expected_ip_reconciliation(declared: str, observed: str) -> tuple[str, str, str, str]:
    """Mirror data dictionary §3.5 with the compose (no VPN CIDR) resolver."""
    declared_class = classify_ip(declared)
    observed_class = classify_ip(observed)
    effective = ""
    if not observed or (observed_class == "UNKNOWN" and declared_class != "UNKNOWN"):
        resolution = "DECLARED_ONLY"
        if declared_class == "PUBLIC":
            effective = declared
    elif declared_class == "PRIVATE" and observed_class == "PUBLIC":
        effective = observed
        resolution = "OBSERVED_PUBLIC_OVER_PRIVATE"
    elif declared_class == "PUBLIC" and observed_class == "PRIVATE":
        effective = declared
        resolution = "DECLARED_PUBLIC_OVER_OBSERVED_PRIVATE"
    elif declared_class == "PUBLIC" and observed_class == "PUBLIC":
        if declared == observed:
            effective = declared
            resolution = "MATCH"
        else:
            resolution = "AMBIGUOUS"
    elif declared == observed and declared_class != "UNKNOWN":
        resolution = "MATCH"
        if declared_class == "PUBLIC":
            effective = declared
    else:
        resolution = "AMBIGUOUS"
    return declared_class, observed_class, resolution, effective


class Redactor:
    """Central redaction for all printed response snippets and diagnostics."""

    def __init__(self):
        self.secrets: set[str] = set()

    def add(self, secret: str):
        if secret and len(secret) >= 8:
            self.secrets.add(secret)

    def redact(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret in sorted(self.secrets, key=len, reverse=True):
            out = out.replace(secret, "[REDACTED]")
        out = PRIVATE_KEY_PATTERN.sub("[REDACTED PRIVATE KEY]", out)
        out = PRIVATE_KEY_MARKER_PATTERN.sub("[REDACTED PRIVATE KEY]", out)
        out = re.sub(
            r"(?i)(authorization\s*:\s*bearer\s+)[^\s\"']+",
            r"\1[REDACTED]",
            out,
        )
        out = re.sub(
            r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}",
            r"\1[REDACTED]",
            out,
        )
        out = JWT_PATTERN.sub("[REDACTED JWT]", out)
        out = TOKEN_PATTERN.sub(
            lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED]{m.group(3)}",
            out,
        )
        return out


REDACTOR = Redactor()


class E2EError(Exception):
    pass


class LeakScanError(E2EError):
    pass


def fail(message: str):
    raise E2EError(REDACTOR.redact(message))


def log(message: str):
    print(f"compose e2e: {REDACTOR.redact(message)}", flush=True)


@dataclass
class Device:
    name: str
    uuid: str
    hostname: str
    platform: str
    client_type: str
    subject_uuid: str
    subject_account: str
    key_path: Path
    csr_path: Path
    cert_path: Path
    approval_capable: bool
    device_token: str = ""
    cert_fingerprint: str = ""


@dataclass
class IssuedRequest:
    label: str
    device: Device
    request_id: str
    key_path: Path
    cert_path: Path
    certificate: dict = field(default_factory=dict)


class HarnessClock:
    """Single injectable wall-clock source for signed timestamps and audit times.

    Waiting/timeouts use monotonic time; every token iat/auth_time/exp and the
    approval authenticated_at are derived from this one source so tokens stay
    inside the CA skew/expiry windows without uncoordinated time.time() calls.
    """

    def __init__(self, now_epoch: Callable[[], float] | None = None):
        self._now_epoch = now_epoch or time.time

    def now_epoch(self) -> float:
        return self._now_epoch()

    def iso(self, seconds_ago: int = 0, *, at_epoch: float | None = None) -> str:
        epoch = self.now_epoch() if at_epoch is None else at_epoch
        value = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc)
        return (value - datetime.timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class ComposeRunner:
    def __init__(self, contract_dir: str):
        self.contract_dir = contract_dir

    def base(self) -> list[str]:
        return [
            "docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE),
            "--profile", "e2e",
        ]

    def env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env["SSHCA_CONTRACT_DIR"] = self.contract_dir
        if extra:
            env.update(extra)
        return env

    def run(self, *args: str, check: bool = True,
            env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        cmd = self.base() + list(args)
        proc = subprocess.run(cmd, env=self.env(env_extra), text=True,
                              capture_output=True, timeout=600)
        if check and proc.returncode != 0:
            detail = ""
            if proc.stderr:
                detail = ": " + proc.stderr.strip()[-800:]
            raise E2EError(REDACTOR.redact(
                f"docker compose {' '.join(args)} failed (exit {proc.returncode}){detail}"
            ))
        return proc

    def cp(self, source: str, destination: Path):
        self.run("cp", source, str(destination))
        os.chmod(destination, 0o600)


class Harness:
    def __init__(self, runner: ComposeRunner, tmp: Path,
                 clock: HarnessClock | None = None):
        self.runner = runner
        self.tmp = tmp
        self.clock = clock or HarnessClock()
        self.secret_strings: list[str] = []
        self.skip_diagnostic_logs = False
        self.server_ca = tmp / "server-ca.pem"
        self.hmac_secret = b""
        self.ca_port = int(os.environ["SSHCA_COMPOSE_CA_PORT"])
        self.target_port = int(os.environ["SSHCA_COMPOSE_SSH_PORT"])
        self.hop_port = int(os.environ["SSHCA_COMPOSE_HOP_SSH_PORT"])
        self.devices: dict[str, Device] = {}
        self.requests: dict[str, IssuedRequest] = {}

    def register_secret(self, value: str):
        if value:
            self.secret_strings.append(value)
            REDACTOR.add(value)

    def leak_fail(self, message: str):
        # Mirror compose-smoke.sh: never dump raw logs after a leak finding.
        self.skip_diagnostic_logs = True
        raise LeakScanError(REDACTOR.redact(message))

    def assert_no_sensitive_material(self, text: str, what: str):
        for secret in self.secret_strings:
            if secret and secret in text:
                self.leak_fail(f"secret material found in {what}")
        for label, pattern in SENSITIVE_PATTERNS:
            if pattern.search(text):
                self.leak_fail(f"{label} found in {what}")

    # ---------------------------------------------------------------- HTTP --
    def _context(self, cert: Path | None = None, key: Path | None = None,
                 ca_file: Path | None = None) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=str(ca_file or self.server_ca))
        if cert is not None or key is not None:
            if cert is None or key is None:
                fail("client cert and key must be supplied together")
            ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
        return ctx

    def request(self, method: str, path: str, *, body: object | None = None,
                token: str | None = None, device: Device | None = None,
                cert: Path | None = None, key: Path | None = None,
                idempotency_key: str | None = None,
                headers: dict[str, str] | None = None,
                ca_file: Path | None = None,
                timeout: int = 20) -> tuple[int, dict[str, str], bytes]:
        cert_file = cert if cert is not None else (device.cert_path if device else None)
        key_file = key if key is not None else (device.key_path if device else None)
        ctx = self._context(cert_file, key_file, ca_file)
        conn = http.client.HTTPSConnection("127.0.0.1", self.ca_port,
                                           context=ctx, timeout=timeout)
        payload = None if body is None else json.dumps(body).encode("utf-8")
        hdrs = {"Accept": "application/json"}
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
        if token is None and device is not None and device.device_token:
            token = device.device_token
        if token is not None:
            hdrs["Authorization"] = "Bearer " + token
        if idempotency_key is not None:
            hdrs["Idempotency-Key"] = idempotency_key
        if headers:
            hdrs.update(headers)
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            response_headers = {k.lower(): v for k, v in resp.getheaders()}
        finally:
            conn.close()
        if token:
            header_text = " ".join(f"{k}: {v}" for k, v in response_headers.items())
            if token in header_text or token.encode("utf-8") in raw:
                self.leak_fail(f"{method} {path} response echoed the presented bearer token")
        return resp.status, response_headers, raw

    def json_request(self, method: str, path: str, **kwargs) -> tuple[int, dict, bytes]:
        status, headers, raw = self.request(method, path, **kwargs)
        parsed = {}
        if raw:
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = {}
        return status, parsed, raw

    def expect_problem(self, status: int, parsed: dict, raw: bytes, want_status: int,
                       want_code: str, what: str) -> dict:
        if status != want_status:
            fail(f"{what}: HTTP {status}, want {want_status}: {raw[:400].decode('utf-8', 'replace')}")
        if not isinstance(parsed, dict) or parsed.get("code") != want_code:
            fail(f"{what}: problem code {parsed.get('code') if isinstance(parsed, dict) else None!r}, want {want_code}")
        return parsed

    # --------------------------------------------------------- bootstrap ----
    def wait_ready(self):
        deadline = time.monotonic() + 120
        ready = False
        while time.monotonic() < deadline:
            try:
                status, _, raw = self.request("GET", "/healthz", timeout=3)
                if status == 200 and raw.decode().strip() == "ok":
                    status, _, raw = self.request("GET", "/readyz", timeout=3)
                    if status == 200 and raw.decode().strip() == "ready":
                        ready = True
                        break
            except Exception:
                pass
            time.sleep(1)
        if not ready:
            fail("CA /healthz or /readyz did not become ready")

    def check_mock_idp(self):
        proc = self.runner.run(
            "exec", "-T", "mock-idp", "sh", "-c",
            'curl -fsS -H "Authorization: Bearer $(cat /run/sshca-idp/idp-token)" '
            '-H "Content-Type: application/json" --data-binary '
            '\'{"subject_uuid":"%s","target_uuid":"%s"}\' '
            'http://127.0.0.1:8080/v1/attributes' % (SUBJECT_ALICE, TARGET_DEVICE),
        )
        attrs = json.loads(proc.stdout)
        if "team-a" not in attrs.get("idp_groups", []) or "dev" not in attrs.get("cmdb_groups", []):
            fail(f"mock IdP returned unexpected attributes: {attrs}")

    def load_hmac_secret(self):
        proc = self.runner.run("exec", "-T", "ca", "cat", "/run/sshca/token-hmac-secret")
        secret = proc.stdout.strip()
        if not secret:
            fail("token HMAC secret file is empty")
        self.hmac_secret = secret.encode("utf-8")
        self.register_secret(secret)

    # ------------------------------------------------------------- crypto ---
    def new_device(self, name: str, uuid: str, hostname: str, platform: str,
                   client_type: str, subject_uuid: str, subject_account: str,
                   approval_capable: bool) -> Device:
        key_path = self.tmp / f"{name}.key"
        csr_path = self.tmp / f"{name}.csr"
        cert_path = self.tmp / f"{name}.crt"
        subprocess.run(
            ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_path)],
            check=True, capture_output=True, timeout=30,
        )
        os.chmod(key_path, 0o600)
        subprocess.run(
            ["openssl", "req", "-new", "-key", str(key_path), "-out", str(csr_path),
             "-subj", f"/CN={name}"],
            check=True, capture_output=True, timeout=30,
        )
        device = Device(
            name=name, uuid=uuid, hostname=hostname, platform=platform,
            client_type=client_type, subject_uuid=subject_uuid,
            subject_account=subject_account, key_path=key_path,
            csr_path=csr_path, cert_path=cert_path,
            approval_capable=approval_capable,
        )
        self.devices[name] = device
        return device

    def issue_enrollment_token(self, device: Device) -> str:
        cmd = [
            "docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE),
            "--profile", "e2e", "run", "--rm", "--no-deps", "-T", "ca",
            "ca-admin", "enrollment-token", "issue",
            "--device-uuid", device.uuid,
            "--client-type", device.client_type,
            "--subject-uuid", device.subject_uuid,
            "--subject-account", device.subject_account,
            "--subject-type", "HUMAN",
            "--ttl", "1h",
            "--actor", "compose-e2e",
        ]
        proc = subprocess.run(cmd, env=self.runner.env(), text=True,
                              capture_output=True, timeout=120)
        if proc.returncode != 0:
            fail(f"ca-admin enrollment-token issue failed (exit {proc.returncode}): {proc.stderr[-500:]}")
        token = ""
        for line in proc.stdout.splitlines():
            if line.startswith("token: "):
                token = line[len("token: "):].strip()
        if len(token) < 32:
            fail("ca-admin did not print a one-time enrollment token")
        return token

    def enrollment_body(self, device: Device) -> dict:
        return {
            "device_uuid": device.uuid,
            "hostname": device.hostname,
            "platform": device.platform,
            "client_type": device.client_type,
            "subject_uuid": device.subject_uuid,
            "subject_account": device.subject_account,
            "csr_pem": device.csr_path.read_text(encoding="utf-8"),
        }

    def pem_fingerprint(self, pem_text: str) -> str:
        lines = [line.strip() for line in pem_text.splitlines()
                 if line.strip() and not line.startswith("-----")]
        der = base64.b64decode("".join(lines))
        return hashlib.sha256(der).hexdigest()

    def enroll(self, device: Device, test_replay_and_wrong_token: bool = False):
        token = self.issue_enrollment_token(device)
        self.register_secret(token)
        body = self.enrollment_body(device)
        if test_replay_and_wrong_token:
            wrong = "wrong-" + secrets.token_hex(16)
            self.register_secret(wrong)
            status, parsed, raw = self.json_request(
                "POST", "/v1/devices/enroll", body=body, token=wrong,
                idempotency_key=self.idem("wrong-enroll"),
            )
            self.expect_problem(status, parsed, raw, 401, "UNAUTHENTICATED",
                                "enrollment with wrong token")
        status, headers, raw = self.request(
            "POST", "/v1/devices/enroll", body=body, token=token,
            idempotency_key=self.idem("enroll-" + device.name),
        )
        if status != 201:
            fail(f"enroll {device.name}: HTTP {status}: {raw[:400].decode('utf-8', 'replace')}")
        response = json.loads(raw.decode("utf-8"))
        if response.get("device_uuid") != device.uuid:
            fail(f"enroll {device.name}: unexpected device_uuid")
        if response.get("client_type") != device.client_type:
            fail(f"enroll {device.name}: unexpected client_type")
        if response.get("approval_capable") is not device.approval_capable:
            fail(f"enroll {device.name}: approval_capable={response.get('approval_capable')}, want {device.approval_capable}")
        cert_pem = response.get("mtls_certificate_pem") or ""
        if "CERTIFICATE" not in cert_pem:
            fail(f"enroll {device.name}: missing mTLS certificate")
        device.cert_path.write_text(cert_pem, encoding="utf-8")
        os.chmod(device.cert_path, 0o600)
        device.cert_fingerprint = self.pem_fingerprint(cert_pem)
        device.device_token = response.get("device_token") or ""
        if not device.device_token:
            fail(f"enroll {device.name}: missing device token")
        self.register_secret(device.device_token)
        if test_replay_and_wrong_token:
            status, parsed, raw = self.json_request(
                "POST", "/v1/devices/enroll", body=body, token=token,
                idempotency_key=self.idem("replay-enroll-" + device.name),
            )
            self.expect_problem(status, parsed, raw, 401, "UNAUTHENTICATED",
                                "replayed enrollment token")

    def make_jwt(self, claims: dict) -> str:
        header = {"alg": "HS256", "typ": "JWT"}

        def enc(value: object) -> str:
            raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        head = enc(header)
        body = enc(claims)
        signing_input = (head + "." + body).encode("ascii")
        signature = hmac.new(self.hmac_secret, signing_input, hashlib.sha256).digest()
        token = head + "." + body + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
        self.register_secret(token)
        return token

    def approver_token(self, device: Device, *, now_epoch: float | None = None,
                       expires_in: int = 300, audience: str = "sshca-approver",
                       role: str = "approver",
                       mtls_fingerprint: str | None = None) -> str:
        now = int(self.clock.now_epoch() if now_epoch is None else now_epoch)
        return self.make_jwt({
            "sub": device.subject_account,
            "aud": audience,
            "role": role,
            "device_uuid": device.uuid,
            "amr": "WINDOWS_HELLO",
            "mtls_fingerprint_sha256": (
                device.cert_fingerprint if mtls_fingerprint is None else mtls_fingerprint
            ),
            "iss": "sshca",
            "iat": now,
            "auth_time": now,
            "exp": now + expires_in,
            "jti": secrets.token_hex(16),
        })

    def sign_assertion(self, device: Device, request_id: str, revision: int, decision: str) -> str:
        payload = f"{request_id}\n{revision}\n{decision}".encode("utf-8")
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", str(device.key_path)],
            input=payload, capture_output=True, timeout=30,
        )
        if proc.returncode != 0:
            fail(f"sign approval assertion for {device.name} failed")
        return base64.b64encode(proc.stdout).decode("ascii")

    @staticmethod
    def idem(label: str) -> str:
        cleaned = "".join(ch for ch in label.lower() if ch.isalnum() or ch == "-")
        return f"e2e-{cleaned or 'op'}-{secrets.token_hex(6)}"

    # ------------------------------------------------------------- flows ----
    def new_ssh_key(self, name: str) -> Path:
        key_path = self.tmp / f"id_{name}"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key_path)],
            check=True, capture_output=True, timeout=30,
        )
        os.chmod(key_path, 0o600)
        return key_path

    def public_key_line(self, key_path: Path) -> str:
        fields = Path(str(key_path) + ".pub").read_text(encoding="utf-8").strip().split()
        if len(fields) < 2:
            fail("ssh-keygen wrote an invalid public key")
        return fields[0] + " " + fields[1]

    def make_cert_body(self, device: Device, key_path: Path, target_uuid: str,
                       target_hostname: str, target_ip: str, connection_mode: str,
                       app_context: str, app_context_source: str, *,
                       approver_uuid: str | None = None,
                       hop: Device | None = None,
                       permit_port_forwarding: bool = False) -> dict:
        audit = {
            "ConnectionMode": connection_mode,
            "Subject_UUID": device.subject_uuid,
            "Subject_Account": device.subject_account,
            "Subject_Type": "HUMAN",
            "Initiator_UUID": device.uuid,
            "Initiator_Hostname": device.hostname,
            "Initiator_IP": INITIATOR_DECLARED_IP,
            "Initiator_Platform": device.platform,
            "Target_UUID": target_uuid,
            "Target_Hostname": target_hostname,
            "Target_IP": target_ip,
            "App_Context": app_context,
            "App_Context_Source": app_context_source,
        }
        if approver_uuid is not None:
            audit["Approver_Device_UUID"] = approver_uuid
        if hop is not None:
            audit.update({
                "TransportHop_UUID": hop.uuid,
                "TransportHop_Hostname": hop.hostname,
                "TransportHop_IP": HOP_IP,
                "TransportHop_Session_ID": HOP_SESSION_ID,
            })
        body = {
            "public_key": self.public_key_line(key_path),
            "ttl_seconds": 300,
            "principals": ["smoke"],
            "audit": audit,
        }
        if permit_port_forwarding:
            body["certificate_options"] = {"permit_port_forwarding": True}
        return body

    def post_certificate(self, device: Device, body: dict, label: str):
        return self.json_request(
            "POST", "/v1/certificates", body=body, device=device,
            idempotency_key=self.idem("create-" + label),
        )

    def create_request_with_key(self, label: str, device: Device, body: dict,
                                key_path: Path) -> IssuedRequest:
        status, parsed, raw = self.post_certificate(device, body, label)
        if status != 202:
            fail(f"create {label}: HTTP {status}: {raw[:500].decode('utf-8', 'replace')}")
        request_id = parsed.get("request_id")
        if not request_id or parsed.get("status") != "PENDING":
            fail(f"create {label}: unexpected receipt {parsed}")
        return IssuedRequest(
            label=label, device=device, request_id=request_id, key_path=key_path,
            cert_path=Path(str(key_path) + "-cert.pub"),
        )

    def get_status(self, request_id: str, device: Device) -> dict:
        status, parsed, raw = self.json_request(
            "GET", f"/v1/certificates/{request_id}", device=device,
        )
        if status != 200:
            fail(f"certificate status {request_id}: HTTP {status}: {raw[:300].decode('utf-8', 'replace')}")
        return parsed

    def pending_items(self, approver: Device) -> list[dict]:
        status, parsed, raw = self.json_request(
            "GET", "/v1/approvals/pending", device=approver,
            token=self.approver_token(approver),
        )
        if status != 200:
            fail(f"pending approvals: HTTP {status}: {raw[:300].decode('utf-8', 'replace')}")
        return parsed.get("items", [])

    def pending_item(self, approver: Device, request_id: str) -> dict:
        for item in self.pending_items(approver):
            if item.get("request_id") == request_id:
                return item
        fail(f"request {request_id} not visible in {approver.name} pending approvals")

    def decide(self, request_id: str, approver: Device, revision: int,
               reason: str = "CHG-2026-E2E") -> tuple[int, dict, bytes]:
        now = self.clock.now_epoch()
        token = self.approver_token(approver, now_epoch=now)
        body = {
            "decision": "APPROVE",
            "expected_revision": revision,
            "reason": reason,
            "approver": {
                "account": approver.subject_account,
                "device_uuid": approver.uuid,
                "hostname": approver.hostname,
                "ip": APPROVER_DECLARED_IP,
                "auth_method": "WINDOWS_HELLO",
                "authenticated_at": self.clock.iso(seconds_ago=1, at_epoch=now),
                "assertion": self.sign_assertion(approver, request_id, revision, "APPROVE"),
            },
        }
        return self.json_request(
            "POST", f"/v1/approvals/{request_id}/decision",
            body=body, device=approver, token=token,
            idempotency_key=self.idem("decide"),
        )

    def issue_and_verify(self, req: IssuedRequest) -> dict:
        status = self.get_status(req.request_id, req.device)
        if status.get("status") != "ISSUED" or not isinstance(status.get("certificate"), dict):
            fail(f"{req.label}: request not issued: {status}")
        certificate = status["certificate"]
        self.verify_certificate(req, certificate)
        req.certificate = certificate
        req.cert_path.write_text(certificate["certificate"].strip() + "\n", encoding="utf-8")
        os.chmod(req.cert_path, 0o644)
        return certificate

    def verify_certificate(self, req: IssuedRequest, certificate: dict):
        cert_line = certificate.get("certificate", "")
        fields = cert_line.split()
        if not fields or fields[0] != "ssh-ed25519-cert-v01@openssh.com":
            fail(f"{req.label}: unexpected certificate type {fields[:1]}")
        if len(fields) > 2:
            fail(f"{req.label}: certificate unexpectedly carries trailing text/comment")
        if certificate.get("principals") != ["smoke"]:
            fail(f"{req.label}: principals = {certificate.get('principals')}")
        if certificate.get("key_id") != "sshca:" + req.request_id:
            fail(f"{req.label}: key_id = {certificate.get('key_id')}")
        if certificate.get("certificate_type") != "user":
            fail(f"{req.label}: certificate_type = {certificate.get('certificate_type')}")
        if req.label == "hop":
            extensions = certificate.get("extensions") or {}
            if extensions.get("permit_port_forwarding") is not True:
                fail(f"hop certificate must permit TCP forwarding for ProxyJump: {extensions}")
        device_uuids = set(ALL_DEVICE_UUIDS) | {d.uuid for d in self.devices.values()}
        haystack = " ".join([
            cert_line, str(certificate.get("key_id", "")),
            " ".join(certificate.get("principals", [])),
            str(certificate.get("comment", "")),
            json.dumps(certificate, sort_keys=True),
        ]).lower()
        for uuid in sorted(device_uuids):
            if uuid.lower() in haystack:
                fail(f"{req.label}: device UUID {uuid} leaked into certificate fields")
        temp_cert = self.tmp / f"inspect-{req.label}.crt"
        temp_cert.write_text(cert_line + "\n", encoding="utf-8")
        proc = subprocess.run(
            ["ssh-keygen", "-L", "-f", str(temp_cert)], capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            fail(f"{req.label}: ssh-keygen cannot parse certificate: {proc.stderr}")
        output = proc.stdout
        if "Type: ssh-ed25519-cert-v01@openssh.com user certificate" not in output:
            fail(f"{req.label}: ssh-keygen certificate type missing")
        if f'Key ID: "sshca:{req.request_id}"' not in output:
            fail(f"{req.label}: ssh-keygen Key ID mismatch: {output}")
        if str(certificate.get("serial")) not in output:
            fail(f"{req.label}: serial missing from ssh-keygen output")
        for uuid in sorted(device_uuids):
            if uuid.lower() in output.lower():
                fail(f"{req.label}: device UUID {uuid} present in certificate parsed fields")

    # ------------------------------------------------------------ sshd -----
    def wait_keyscan(self, port: int, label: str) -> str:
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            try:
                proc = subprocess.run(
                    ["ssh-keyscan", "-T", "3", "-t", "ed25519", "-p", str(port), "127.0.0.1"],
                    capture_output=True, text=True, timeout=10,
                )
                lines = [line for line in proc.stdout.splitlines()
                         if line.strip() and not line.startswith("#")]
                if proc.returncode == 0 and lines:
                    return lines[0]
            except Exception:
                pass
            time.sleep(1)
        fail(f"{label} sshd did not become reachable on port {port}")

    def prepare_known_hosts(self):
        target_line = self.wait_keyscan(self.target_port, "target")
        hop_line = self.wait_keyscan(self.hop_port, "hop")
        target_fields = target_line.split()
        hop_fields = hop_line.split()
        if len(target_fields) < 3 or len(hop_fields) < 3:
            fail("ssh-keyscan returned malformed host keys")
        target_key = " ".join(target_fields[1:3])
        hop_key = " ".join(hop_fields[1:3])
        lines = [
            f"[127.0.0.1]:{self.target_port} {target_key}",
            f"target-direct {target_key}",
            f"target-sshd {target_key}",
            f"[target-sshd]:22 {target_key}",
            f"target-hop {target_key}",
            f"[127.0.0.1]:{self.hop_port} {hop_key}",
            f"hop {hop_key}",
        ]
        self.known_hosts = self.tmp / "known_hosts"
        self.known_hosts.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.chmod(self.known_hosts, 0o600)

    def write_ssh_config(self, name: str, *, key_path: Path, cert_path: Path | None,
                         target_alias: str) -> Path:
        config_path = self.tmp / f"ssh_config_{name}"
        entries: list[str] = []

        def add_host(alias: str, host_name: str, port: int, cert: Path | None,
                     jump: str | None = None):
            entries.extend([
                f"Host {alias}",
                f"  HostName {host_name}",
                f"  Port {port}",
                "  User smoke",
                f"  IdentityFile {key_path}",
            ])
            if cert is not None:
                entries.append(f"  CertificateFile {cert}")
            entries.extend([
                "  IdentitiesOnly yes",
                f"  UserKnownHostsFile {self.known_hosts}",
                "  GlobalKnownHostsFile /dev/null",
                "  StrictHostKeyChecking yes",
                "  BatchMode yes",
                "  PasswordAuthentication no",
                "  KbdInteractiveAuthentication no",
                "  PreferredAuthentications publickey",
                "  LogLevel ERROR",
            ])
            if jump:
                entries.append(f"  ProxyJump {jump}")

        if name.startswith("hop"):
            # The hop client resolves the target on the compose network after
            # the hop-only sshd forwards the TCP stream (no target cert stored
            # on the hop container).
            add_host("hop-jump", "127.0.0.1", self.hop_port, cert_path)
            add_host(target_alias, "target-sshd", 22, cert_path, jump="hop-jump")
        else:
            add_host(target_alias, "127.0.0.1", self.target_port, cert_path)
        config_path.write_text("\n".join(entries) + "\n", encoding="utf-8")
        os.chmod(config_path, 0o600)
        return config_path

    def ssh_login(self, config_path: Path, alias: str, marker: str):
        proc = subprocess.run(
            ["ssh", "-F", str(config_path), alias, f"echo {marker}"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0 or marker not in proc.stdout:
            fail(f"ssh login via {alias} failed (exit {proc.returncode}): {proc.stderr[-400:]}")
        return proc.stdout

    def certificate_login(self, req: IssuedRequest, alias: str, marker: str):
        config = self.write_ssh_config(
            req.label, key_path=req.key_path, cert_path=req.cert_path,
            target_alias=alias,
        )
        self.ssh_login(config, alias, marker)

    def ssh_login_must_fail(self, config_path: Path, alias: str):
        proc = subprocess.run(
            ["ssh", "-F", str(config_path), alias, "echo SHOULD_NOT_LOGIN"],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode == 0 or "SHOULD_NOT_LOGIN" in proc.stdout:
            fail(f"ssh login via {alias} unexpectedly succeeded without a valid certificate")

    def assert_hop_boundary(self):
        proc = self.runner.run(
            "exec", "-T", "hop-sshd", "sh", "-c",
            "set -eu; "
            "test \"$(ls -A /trust)\" = \"ca.pub\"; "
            "test -z \"$(find /home/smoke -type f -print -quit)\"; "
            "test -z \"$(find /tmp -maxdepth 1 -type f -print -quit)\"; "
            "grep -Eq '^[[:space:]]*TrustedUserCAKeys[[:space:]]+/trust/ca.pub$' /etc/ssh/sshd_config; "
            "grep -Eq '^[[:space:]]*AuthorizedKeysFile[[:space:]]+none$' /etc/ssh/sshd_config",
        )
        if proc.returncode != 0:
            fail("hop-sshd boundary check failed")

    # ----------------------------------------------------------- audit -----
    def export_audit(self) -> tuple[list[dict], str]:
        remote_dir = "/tmp/sshca-e2e-audit"
        self.runner.run("exec", "-T", "ca", "sh", "-c", f"rm -rf {remote_dir} && mkdir -p {remote_dir}")
        proc = self.runner.run(
            "exec", "-T", "ca", "/usr/local/bin/ca-entrypoint.sh",
            "ca-audit-export", "-action", "export", "-dir", remote_dir, "-limit", "1000",
        )
        output = proc.stdout.strip()
        if "exported=" not in output or "failed=0" not in output:
            fail(f"ca-audit-export failed: {output[-300:]}")
        try:
            exported = int(output.split("exported=")[1].split()[0])
        except Exception:
            exported = 0
        if exported <= 0:
            fail(f"ca-audit-export exported no events: {output}")
        raw_proc = self.runner.run(
            "exec", "-T", "ca", "sh", "-c",
            f"for f in {remote_dir}/audit-v1-*.jsonl; do test -f \"$f\" && cat \"$f\"; done",
        )
        raw = raw_proc.stdout
        self.runner.run("exec", "-T", "ca", "sh", "-c", f"rm -rf {remote_dir}", check=False)
        events: list[dict] = []
        for line in raw.splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj.get("record_type") == "event":
                events.append(obj["event"])
        if not events:
            fail("audit export contained no event records")
        return events, raw

    def events_for(self, events: list[dict], request_id: str) -> list[dict]:
        selected = [event for event in events if event.get("RequestID") == request_id]
        if not selected:
            fail(f"no audit events exported for request {request_id}")
        return selected

    # --------------------------------------------------------- scenarios --
    def enroll_all(self):
        specs = [
            ("direct_initiator", DIRECT_INITIATOR, "linux-headless-01", "LINUX",
             "LINUX_HEADLESS", SUBJECT_ALICE, SUBJECT_ALICE_ACCOUNT, False),
            ("windows_initiator", WINDOWS_INITIATOR, "win-alice-01", "WINDOWS",
             "WINDOWS_GUI", SUBJECT_ALICE, SUBJECT_ALICE_ACCOUNT, True),
            ("approver_alice", APPROVER_ALICE, "win-alice-approver", "WINDOWS",
             "WINDOWS_GUI", SUBJECT_ALICE, SUBJECT_ALICE_ACCOUNT, True),
            ("approver_alice_alt", APPROVER_ALICE_ALT, "win-alice-approver-2", "WINDOWS",
             "WINDOWS_GUI", SUBJECT_ALICE, SUBJECT_ALICE_ACCOUNT, True),
            ("approver_bob", APPROVER_BOB, "win-bob-approver", "WINDOWS",
             "WINDOWS_GUI", SUBJECT_BOB, SUBJECT_BOB_ACCOUNT, True),
            ("hop", HOP_DEVICE, HOP_HOSTNAME, "LINUX", "LINUX_HEADLESS",
             SUBJECT_ALICE, SUBJECT_ALICE_ACCOUNT, False),
        ]
        for spec in specs:
            self.enroll(
                self.new_device(*spec),
                test_replay_and_wrong_token=spec[0] == "direct_initiator",
            )

    def negative_tls_and_token_boundary(self):
        direct = self.devices["direct_initiator"]
        alice = self.devices["approver_alice"]
        bob = self.devices["approver_bob"]

        def expect_unauthenticated(method: str, path: str, token: str, what: str,
                                   device: Device | None = None):
            # request() rejects any response/header echo of the presented token.
            status, parsed, raw = self.json_request(method, path, device=device, token=token)
            self.expect_problem(status, parsed, raw, 401, "UNAUTHENTICATED", what)

        # No client certificate, even with a valid device token.
        expect_unauthenticated("GET", "/v1/ca/public-keys", direct.device_token,
                               "device token without mTLS")
        # Invalid device token with a valid mTLS certificate.
        invalid_token = "not-a-valid-token-" + secrets.token_hex(8)
        self.register_secret(invalid_token)
        expect_unauthenticated("GET", "/v1/ca/public-keys", invalid_token,
                               "invalid device token with mTLS", device=direct)
        # Device token paired with another device's valid mTLS certificate.
        expect_unauthenticated("GET", "/v1/ca/public-keys", alice.device_token,
                               "mismatched device token/mTLS certificate", device=direct)
        # Role confusion: device token on an approver endpoint, approver token
        # on a device endpoint.
        expect_unauthenticated("GET", "/v1/approvals/pending", direct.device_token,
                               "device token used as approver token", device=alice)
        expect_unauthenticated("GET", "/v1/ca/public-keys", self.approver_token(alice),
                               "approver token used as device token", device=alice)
        # Approver-token errors: malformed token, expired token, signed token
        # with the wrong scope, and a token bound to a different device cert.
        invalid_approver = "not-an-approver-token-" + secrets.token_hex(8)
        self.register_secret(invalid_approver)
        expect_unauthenticated("GET", "/v1/approvals/pending", invalid_approver,
                               "malformed approver token", device=alice)
        expect_unauthenticated("GET", "/v1/approvals/pending",
                               self.approver_token(alice, expires_in=-60),
                               "expired approver token", device=alice)
        expect_unauthenticated("GET", "/v1/approvals/pending",
                               self.approver_token(alice, audience="sshca-device", role="cli"),
                               "wrong-scope approver token", device=alice)
        expect_unauthenticated("GET", "/v1/approvals/pending",
                               self.approver_token(alice),
                               "approver token with mismatched device certificate", device=bob)
        # A certificate not issued by the device CA fails the TLS handshake.
        bogus_key = self.tmp / "bogus-client.key"
        bogus_cert = self.tmp / "bogus-client.crt"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-keyout", str(bogus_key), "-out", str(bogus_cert),
             "-days", "1", "-subj", "/CN=untrusted-client"],
            check=True, capture_output=True, timeout=30,
        )
        os.chmod(bogus_key, 0o600)
        os.chmod(bogus_cert, 0o600)
        failed = False
        try:
            self.request("GET", "/v1/ca/public-keys", cert=bogus_cert, key=bogus_key,
                         token=direct.device_token)
        except ssl.SSLError:
            failed = True
        except OSError:
            failed = True
        if not failed:
            fail("self-signed mTLS client certificate was not rejected at the TLS boundary")
        # Real server certificate verification: trusting an unrelated CA must fail.
        wrong_ca = self.tmp / "wrong-ca.pem"
        shutil.copyfile(bogus_cert, wrong_ca)
        failed = False
        try:
            self.request("GET", "/healthz", ca_file=wrong_ca)
        except ssl.SSLError:
            failed = True
        if not failed:
            fail("server certificate verification accepted an unrelated CA")

    def scenario_direct(self):
        device = self.devices["direct_initiator"]
        approver = self.devices["approver_alice"]
        key_path = self.new_ssh_key("direct")
        body = self.make_cert_body(
            device, key_path, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "DIRECT", "ssh", "DECLARED", approver_uuid=approver.uuid,
        )
        req = self.create_request_with_key("direct", device, body, key_path)
        item = self.pending_item(approver, req.request_id)
        if item.get("connection_mode") != "DIRECT" or item.get("transport_hop") is not None:
            fail(f"direct pending item connection/transport_hop wrong: {item}")
        if item.get("app_context") != "ssh" or item.get("app_context_source") != "DECLARED":
            fail(f"direct pending item app context wrong: {item}")
        direct_status = self.get_status(req.request_id, device)
        if direct_status.get("status") != "PENDING" or direct_status.get("certificate") is not None:
            fail(f"direct request should be PENDING before approval: {direct_status}")

        status, parsed, raw = self.decide(req.request_id, approver, 0)
        if status != 200 or parsed.get("status") != "ISSUED" or parsed.get("certificate_ready") is not True:
            fail(f"direct approval failed: HTTP {status} {raw[:400].decode('utf-8', 'replace')}")
        self.issue_and_verify(req)
        self.certificate_login(req, "target-direct", "DIRECT_E2E_OK")
        # Without the certificate the key alone must not authenticate.
        no_cert_key = self.tmp / "direct_nocert"
        shutil.copyfile(req.key_path, no_cert_key)
        os.chmod(no_cert_key, 0o600)
        no_cert_config = self.write_ssh_config(
            "direct_nocert", key_path=no_cert_key, cert_path=None,
            target_alias="target-direct-nocert",
        )
        self.ssh_login_must_fail(no_cert_config, "target-direct-nocert")
        self.requests["direct"] = req
        log("DIRECT scenario passed (enroll -> request -> approval -> issuance -> real sshd login)")

    def scenario_transport_hop_and_degraded(self):
        device = self.devices["windows_initiator"]
        hop = self.devices["hop"]

        # Positive Via Transport Hop scenario with real ProxyJump.
        key_path = self.new_ssh_key("hop")
        body = self.make_cert_body(
            device, key_path, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "VIA_TRANSPORT_HOP", "vscode", "PROCESS_TREE", hop=hop,
            permit_port_forwarding=True,
        )
        req = self.create_request_with_key("hop", device, body, key_path)
        item = self.pending_item(device, req.request_id)
        if item.get("connection_mode") != "VIA_TRANSPORT_HOP":
            fail(f"hop pending mode wrong: {item}")
        hop_ref = item.get("transport_hop") or {}
        if (hop_ref.get("device_uuid") != HOP_DEVICE or
                hop_ref.get("hostname") != HOP_HOSTNAME or
                hop_ref.get("ip") != HOP_IP):
            fail(f"hop pending transport_hop wrong: {hop_ref}")
        if item.get("app_context") != "vscode" or item.get("app_context_source") != "PROCESS_TREE":
            fail(f"hop pending app context wrong: {item}")
        risk_flags = set((item.get("risk") or {}).get("flags") or [])
        if "APP_CONTEXT_UNAVAILABLE" in risk_flags or "UNKNOWN_APP_CONTEXT" in risk_flags:
            fail(f"hop scenario unexpectedly raised app-context risk flags: {risk_flags}")

        status, parsed, raw = self.decide(req.request_id, device, 0)
        if status != 200 or parsed.get("status") != "ISSUED":
            fail(f"hop self-approval failed: HTTP {status} {raw[:400].decode('utf-8', 'replace')}")
        self.issue_and_verify(req)
        self.certificate_login(req, "target-hop", "HOP_E2E_OK")
        self.assert_hop_boundary()
        self.requests["hop"] = req
        log("Via Transport Hop scenario passed (real ProxyJump, TCP-only hop holds no target cert)")

        # Degraded App Context: UNAVAILABLE requires unknown + risk flags.
        key2 = self.new_ssh_key("degraded")
        body2 = self.make_cert_body(
            device, key2, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "VIA_TRANSPORT_HOP", "unknown", "UNAVAILABLE", hop=hop,
        )
        req2 = self.create_request_with_key("degraded", device, body2, key2)
        item2 = self.pending_item(device, req2.request_id)
        if (item2.get("app_context") != "unknown" or
                item2.get("app_context_source") != "UNAVAILABLE" or
                item2.get("connection_mode") != "VIA_TRANSPORT_HOP"):
            fail(f"degraded pending item context wrong: {item2}")
        risk = item2.get("risk") or {}
        flags = set(risk.get("flags") or [])
        for required_flag in ("APP_CONTEXT_UNAVAILABLE", "UNKNOWN_APP_CONTEXT"):
            if required_flag not in flags:
                fail(f"degraded pending risk flags missing {required_flag}: {flags}")
        # The compose loopback port mapping makes the CA observe the Docker
        # bridge gateway source, so an architecture-realistic private declared
        # hop IP may add the contract's IP ambiguity pair and raise HIGH; when
        # the pair is absent the app-context flags alone are MEDIUM.
        ip_flags = {"SOURCE_IP_MISMATCH", "IP_AMBIGUOUS"}
        if (flags & ip_flags) not in (set(), ip_flags):
            fail(f"degraded pending risk flags contain half the IP ambiguity pair: {flags}")
        want_level = "HIGH" if flags & ip_flags else "MEDIUM"
        if risk.get("level") != want_level:
            fail(f"degraded pending risk level = {risk.get('level')}, want {want_level}: {flags}")

        # Negative: UNAVAILABLE with a non-unknown App_Context is rejected.
        bad_key = self.new_ssh_key("bad-degraded")
        bad_body = self.make_cert_body(
            device, bad_key, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "VIA_TRANSPORT_HOP", "vscode", "UNAVAILABLE", hop=hop,
        )
        status, parsed, raw = self.post_certificate(device, bad_body, "bad-degraded")
        self.expect_problem(status, parsed, raw, 422, "VALIDATION_FAILED",
                            "UNAVAILABLE with non-unknown App_Context")

        # Negative: DIRECT must not carry TransportHop fields.
        bad_direct_key = self.new_ssh_key("bad-direct-hop")
        bad_direct_body = self.make_cert_body(
            device, bad_direct_key, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "DIRECT", "ssh", "DECLARED", hop=hop,
        )
        status, parsed, raw = self.post_certificate(device, bad_direct_body, "bad-direct-hop")
        self.expect_problem(status, parsed, raw, 422, "VALIDATION_FAILED",
                            "DIRECT with TransportHop fields")

        # Negative: unknown hop and forged hop hostname are DEVICE_MISMATCH.
        unknown_hop = Device(
            name="unknown_hop", uuid=UNKNOWN_HOP_DEVICE,
            hostname="unknown-hop", platform="LINUX", client_type="LINUX_HEADLESS",
            subject_uuid=SUBJECT_ALICE, subject_account=SUBJECT_ALICE_ACCOUNT,
            key_path=self.tmp / "unused.key", csr_path=self.tmp / "unused.csr",
            cert_path=self.tmp / "unused.crt", approval_capable=False,
        )
        unknown_key = self.new_ssh_key("unknown-hop")
        unknown_body = self.make_cert_body(
            device, unknown_key, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "VIA_TRANSPORT_HOP", "vscode", "PROCESS_TREE", hop=unknown_hop,
        )
        status, parsed, raw = self.post_certificate(device, unknown_body, "unknown-hop")
        self.expect_problem(status, parsed, raw, 403, "DEVICE_MISMATCH", "unknown TransportHop")
        forged_key = self.new_ssh_key("forged-hop")
        forged_body = self.make_cert_body(
            device, forged_key, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "VIA_TRANSPORT_HOP", "vscode", "PROCESS_TREE", hop=hop,
        )
        forged_body["audit"]["TransportHop_Hostname"] = "rogue-hop"
        status, parsed, raw = self.post_certificate(device, forged_body, "forged-hop")
        self.expect_problem(status, parsed, raw, 403, "DEVICE_MISMATCH",
                            "forged TransportHop hostname")

        status, parsed, raw = self.decide(req2.request_id, device, 0)
        if status != 200 or parsed.get("status") != "ISSUED":
            fail(f"degraded self-approval failed: HTTP {status} {raw[:400].decode('utf-8', 'replace')}")
        self.issue_and_verify(req2)
        self.requests["degraded"] = req2
        log("App Context degraded scenario passed (UNAVAILABLE -> unknown + risk flags)")

    def scenario_two_person(self):
        device = self.devices["direct_initiator"]
        primary = self.devices["approver_alice"]
        alt = self.devices["approver_alice_alt"]
        bob = self.devices["approver_bob"]
        key_path = self.new_ssh_key("two_person")
        body = self.make_cert_body(
            device, key_path, TWO_PERSON_TARGET, TWO_PERSON_TARGET_HOSTNAME,
            TWO_PERSON_TARGET_IP, "DIRECT", "ssh", "DECLARED",
        )
        req = self.create_request_with_key("two_person", device, body, key_path)
        item = self.pending_item(primary, req.request_id)
        reasons = set(item.get("policy_reasons") or [])
        if "APPROVER_RULE:compose-two-person-primary" not in reasons and "APPROVER_RULE" not in reasons:
            # The route reason is persisted as APPROVER_RULE[:name].
            if not any(str(reason).startswith("APPROVER_RULE") for reason in reasons):
                fail(f"two-person primary route not policy-resolved: {reasons}")

        # Second approver cannot decide before the routed primary.
        status, parsed, raw = self.decide(req.request_id, bob, 0)
        self.expect_problem(status, parsed, raw, 403, "FORBIDDEN",
                            "secondary approver deciding first")

        # Primary approves; request still PENDING until the second subject.
        status, parsed, raw = self.decide(req.request_id, primary, 0)
        if status != 200 or parsed.get("certificate_ready") is not False:
            fail(f"primary two-person approval failed: HTTP {status} {raw[:400].decode('utf-8', 'replace')}")
        pending_status = self.get_status(req.request_id, device)
        if pending_status.get("status") != "PENDING" or pending_status.get("certificate") is not None:
            fail(f"two-person request issued after only one approval: {pending_status}")
        rev = int(pending_status.get("revision", 1))

        # Same device again and same Subject via another GUI device are rejected.
        status, parsed, raw = self.decide(req.request_id, primary, rev)
        self.expect_problem(status, parsed, raw, 409, "APPROVAL_ALREADY_DECIDED",
                            "duplicate device second approval")
        status, parsed, raw = self.decide(req.request_id, alt, rev)
        self.expect_problem(status, parsed, raw, 409, "APPROVAL_ALREADY_DECIDED",
                            "same Subject second approval")
        # Unrouted GUI device (same Subject but not in routed approver set).
        status, parsed, raw = self.decide(req.request_id, self.devices["windows_initiator"], rev)
        self.expect_problem(status, parsed, raw, 403, "FORBIDDEN",
                            "unrouted GUI second approver")

        status, parsed, raw = self.decide(req.request_id, bob, rev)
        if status != 200 or parsed.get("status") != "ISSUED" or parsed.get("certificate_ready") is not True:
            fail(f"second approver failed: HTTP {status} {raw[:400].decode('utf-8', 'replace')}")
        self.issue_and_verify(req)
        self.certificate_login(req, "target-two-person", "TWO_PERSON_E2E_OK")
        self.requests["two_person"] = req
        log("Two-person approval scenario passed (distinct Subjects, duplicate/same-person rejected)")

    def switch_policy_to_single_device(self):
        self.runner.run(
            "up", "-d", "--no-deps", "ca",
            env_extra={"SSHCA_COMPOSE_POLICY_FILE": "/etc/sshca/policy-single-device.yaml"},
        )
        self.wait_ready()

    def scenario_single_device(self):
        device = self.devices["direct_initiator"]
        approver = self.devices["approver_alice"]
        bob = self.devices["approver_bob"]
        key_path = self.new_ssh_key("single_device")
        body = self.make_cert_body(
            device, key_path, TARGET_DEVICE, TARGET_HOSTNAME, TARGET_IP,
            "DIRECT", "ssh", "DECLARED", approver_uuid=approver.uuid,
        )
        req = self.create_request_with_key("single_device", device, body, key_path)
        item = self.pending_item(approver, req.request_id)
        if "SINGLE_DEVICE_EXCEPTION" not in set(item.get("policy_reasons") or []):
            fail(f"single-device pending item missing SINGLE_DEVICE_EXCEPTION: {item.get('policy_reasons')}")
        status, parsed, raw = self.decide(req.request_id, approver, 0)
        if status != 200 or parsed.get("status") != "ISSUED" or parsed.get("certificate_ready") is not True:
            fail(f"single-device approval failed: HTTP {status} {raw[:400].decode('utf-8', 'replace')}")
        self.issue_and_verify(req)
        latest = self.get_status(req.request_id, device)
        rev = int(latest.get("revision", 0))
        status, parsed, raw = self.decide(req.request_id, bob, rev)
        self.expect_problem(status, parsed, raw, 409, "APPROVAL_ALREADY_DECIDED",
                            "second approver after single-device issuance")
        self.certificate_login(req, "target-single", "SINGLE_DEVICE_E2E_OK")
        self.requests["single_device"] = req
        log("Single-Device Mode scenario passed (required_approvals=1 exception audited, no fake approver)")

    def assert_event_ip_reconciliation(self, event: dict, label: str, *, via_hop: bool):
        if event.get("Declared_Initiator_IP") != INITIATOR_DECLARED_IP:
            fail(f"{label}: Declared_Initiator_IP = {event.get('Declared_Initiator_IP')!r}, want {INITIATOR_DECLARED_IP}")
        if event.get("Initiator_IP") != INITIATOR_DECLARED_IP:
            fail(f"{label}: Initiator_IP = {event.get('Initiator_IP')!r}, want {INITIATOR_DECLARED_IP}")
        hop_fields = (
            "TransportHop_UUID", "TransportHop_Hostname", "TransportHop_IP",
            "Declared_TransportHop_IP", "TransportHop_Session_ID",
        )
        if via_hop:
            if (event.get("TransportHop_UUID") != HOP_DEVICE or
                    event.get("TransportHop_Hostname") != HOP_HOSTNAME or
                    event.get("TransportHop_IP") != HOP_IP or
                    event.get("Declared_TransportHop_IP") != HOP_IP or
                    event.get("TransportHop_Session_ID") != HOP_SESSION_ID):
                fail(f"{label}: TransportHop boundary fields wrong: {event}")
            declared_endpoint = HOP_IP
        else:
            for field in hop_fields:
                if field in event:
                    fail(f"{label}: DIRECT audit must omit {field}: {event}")
            declared_endpoint = INITIATOR_DECLARED_IP
        observed = event.get("Observed_Source_IP")
        if not isinstance(observed, str) or not observed:
            fail(f"{label}: missing Observed_Source_IP: {event}")
        try:
            ipaddress.ip_address(observed)
        except ValueError:
            fail(f"{label}: Observed_Source_IP is not an IP address: {observed!r}")
        declared_class, observed_class, resolution, effective = expected_ip_reconciliation(
            declared_endpoint, observed
        )
        if event.get("Declared_IP_Class") not in VALID_IP_CLASSES or event.get("Declared_IP_Class") != declared_class:
            fail(f"{label}: Declared_IP_Class = {event.get('Declared_IP_Class')!r}, want {declared_class}")
        if event.get("Observed_IP_Class") not in VALID_IP_CLASSES or event.get("Observed_IP_Class") != observed_class:
            fail(f"{label}: Observed_IP_Class = {event.get('Observed_IP_Class')!r}, want {observed_class}")
        if event.get("IP_Resolution") not in VALID_IP_RESOLUTIONS or event.get("IP_Resolution") != resolution:
            fail(f"{label}: IP_Resolution = {event.get('IP_Resolution')!r}, want {resolution}")
        if event.get("Effective_Public_IP", "") != effective:
            fail(f"{label}: Effective_Public_IP = {event.get('Effective_Public_IP', '')!r}, want {effective!r}")

    def assert_audit_evidence(self, events: list[dict], raw_audit: str):
        # Direct: full audit context and issuance/approval evidence.
        direct = self.requests["direct"]
        direct_events = self.events_for(events, direct.request_id)
        direct_types = [event.get("EventType") for event in direct_events]
        for want in ("REQUEST_RECEIVED", "APPROVAL_GRANTED", "CERTIFICATE_ISSUED"):
            if want not in direct_types:
                fail(f"direct audit missing {want}: {direct_types}")
        for event in direct_events:
            if (event.get("ConnectionMode") != "DIRECT" or
                    event.get("Subject_UUID") != SUBJECT_ALICE or
                    event.get("Initiator_UUID") != DIRECT_INITIATOR or
                    event.get("Target_UUID") != TARGET_DEVICE or
                    event.get("App_Context") != "ssh" or
                    event.get("App_Context_Source") != "DECLARED" or
                    event.get("Principals") != ["smoke"]):
                fail(f"direct audit context wrong: {event}")
            self.assert_event_ip_reconciliation(event, "direct", via_hop=False)
        for event in direct_events:
            if event.get("EventType") == "APPROVAL_GRANTED":
                if (event.get("Approver_UUID") != SUBJECT_ALICE or
                        event.get("Approver_Device_UUID") != APPROVER_ALICE or
                        event.get("Approval_Method") != "WINDOWS_HELLO" or
                        event.get("Approval_Assertion_Verified") is not True or
                        not event.get("ApprovedAt")):
                    fail(f"direct approval audit fields wrong: {event}")
            if event.get("EventType") == "CERTIFICATE_ISSUED":
                if (event.get("Certificate_Key_ID") != "sshca:" + direct.request_id or
                        event.get("Certificate_Serial") != str(direct.certificate.get("serial")) or
                        not event.get("CA_Key_ID")):
                    fail(f"direct issued audit fields wrong: {event}")

        # Hop: audit TransportHop_* declaration and PROCESS_TREE context.
        hop = self.requests["hop"]
        hop_events = self.events_for(events, hop.request_id)
        for event in hop_events:
            if (event.get("ConnectionMode") != "VIA_TRANSPORT_HOP" or
                    event.get("Initiator_UUID") != WINDOWS_INITIATOR or
                    event.get("Subject_UUID") != SUBJECT_ALICE or
                    event.get("App_Context") != "vscode" or
                    event.get("App_Context_Source") != "PROCESS_TREE" or
                    event.get("Target_UUID") != TARGET_DEVICE):
                fail(f"hop audit context wrong: {event}")
            self.assert_event_ip_reconciliation(event, "hop", via_hop=True)

        # Degraded: audit unknown/UNAVAILABLE plus the declared hop boundary.
        degraded = self.requests["degraded"]
        degraded_events = self.events_for(events, degraded.request_id)
        for event in degraded_events:
            if (event.get("ConnectionMode") != "VIA_TRANSPORT_HOP" or
                    event.get("Initiator_UUID") != WINDOWS_INITIATOR or
                    event.get("Subject_UUID") != SUBJECT_ALICE or
                    event.get("Target_UUID") != TARGET_DEVICE or
                    event.get("App_Context") != "unknown" or
                    event.get("App_Context_Source") != "UNAVAILABLE" or
                    event.get("Principals") != ["smoke"]):
                fail(f"degraded audit context wrong: {event}")
            self.assert_event_ip_reconciliation(event, "degraded", via_hop=True)

        # Two-person: exactly two distinct-Subject APPROVAL_GRANTED events, one
        # non-initiator, and the rejected attempts audited.
        two = self.requests["two_person"]
        two_events = self.events_for(events, two.request_id)
        for event in two_events:
            if (event.get("ConnectionMode") != "DIRECT" or
                    event.get("Subject_UUID") != SUBJECT_ALICE or
                    event.get("Initiator_UUID") != DIRECT_INITIATOR or
                    event.get("Target_UUID") != TWO_PERSON_TARGET or
                    event.get("App_Context") != "ssh" or
                    event.get("App_Context_Source") != "DECLARED" or
                    event.get("Principals") != ["smoke"]):
                fail(f"two-person audit context wrong: {event}")
            self.assert_event_ip_reconciliation(event, "two_person", via_hop=False)
        granted = [event for event in two_events if event.get("EventType") == "APPROVAL_GRANTED"]
        if len(granted) != 2:
            fail(f"two-person audit has {len(granted)} APPROVAL_GRANTED events, want 2")
        subjects = {event.get("Approver_UUID") for event in granted}
        devices = {event.get("Approver_Device_UUID") for event in granted}
        if subjects != {SUBJECT_ALICE, SUBJECT_BOB}:
            fail(f"two-person approver subjects = {subjects}")
        if devices != {APPROVER_ALICE, APPROVER_BOB}:
            fail(f"two-person approver devices = {devices}")
        if not any(subject != SUBJECT_ALICE for subject in subjects):
            fail("two-person approvals lack a non-initiator Subject")
        for event in granted:
            reasons = set(event.get("Policy_Reasons") or [])
            if "SINGLE_DEVICE_EXCEPTION" in reasons:
                fail("two-person approval unexpectedly marked as single-device exception")
            if event.get("Approval_Assertion_Verified") is not True:
                fail(f"two-person approval missing assertion verification: {event}")
        routing_denials = [
            event for event in two_events if event.get("EventType") == "APPROVAL_ROUTING_DENIED"
        ]
        if not any(event.get("Approver_Device_UUID") == APPROVER_BOB for event in routing_denials):
            fail("two-person audit missing routing denial for secondary-first attempt")
        for event in routing_denials:
            if event.get("Routing_Denial_Reason") != "APPROVER_ROUTING_DENIED":
                fail(f"routing denial reason wrong: {event}")
            if "ApprovedAt" in event:
                fail("routing denial must not carry ApprovedAt")
        issued = [event for event in two_events if event.get("EventType") == "CERTIFICATE_ISSUED"]
        if len(issued) != 1:
            fail(f"two-person audit has {len(issued)} CERTIFICATE_ISSUED events, want 1")

        # Single-Device Mode: exactly one approver and explicit audit exception.
        single = self.requests["single_device"]
        single_events = self.events_for(events, single.request_id)
        for event in single_events:
            if (event.get("ConnectionMode") != "DIRECT" or
                    event.get("Subject_UUID") != SUBJECT_ALICE or
                    event.get("Initiator_UUID") != DIRECT_INITIATOR or
                    event.get("Target_UUID") != TARGET_DEVICE or
                    event.get("App_Context") != "ssh" or
                    event.get("App_Context_Source") != "DECLARED" or
                    event.get("Principals") != ["smoke"]):
                fail(f"single-device audit context wrong: {event}")
            self.assert_event_ip_reconciliation(event, "single_device", via_hop=False)
        single_granted = [
            event for event in single_events if event.get("EventType") == "APPROVAL_GRANTED"
        ]
        if len(single_granted) != 1:
            fail(f"single-device audit has {len(single_granted)} APPROVAL_GRANTED events, want 1")
        event = single_granted[0]
        if event.get("Approver_UUID") != SUBJECT_ALICE or event.get("Approver_Device_UUID") != APPROVER_ALICE:
            fail(f"single-device approver fields wrong: {event}")
        if "SINGLE_DEVICE_EXCEPTION" not in set(event.get("Policy_Reasons") or []):
            fail(f"single-device APPROVAL_GRANTED lacks SINGLE_DEVICE_EXCEPTION: {event.get('Policy_Reasons')}")
        for required in ("REQUEST_RECEIVED", "CERTIFICATE_ISSUED"):
            if required not in [item.get("EventType") for item in single_events]:
                fail(f"single-device audit missing {required}")

        # Leak scan over the full exported audit stream and container logs,
        # including exact secret values and private-key/Bearer/JWT/token shapes.
        self.assert_no_sensitive_material(raw_audit, "exported audit records")
        logs_proc = self.runner.run("logs", "--no-color", check=False)
        logs = (logs_proc.stdout or "") + (logs_proc.stderr or "")
        if not logs.strip():
            self.skip_diagnostic_logs = True
            fail("compose logs are empty; redaction scan would be vacuous")
        self.assert_no_sensitive_material(logs, "compose logs")

    def run(self):
        log(f"starting isolated compose project {PROJECT}")
        self.runner.run("up", "-d", "--build")
        self.runner.cp("ca:/run/sshca/server-ca.pem", self.server_ca)
        self.wait_ready()
        self.check_mock_idp()
        self.load_hmac_secret()
        self.prepare_known_hosts()
        self.enroll_all()
        self.negative_tls_and_token_boundary()
        self.scenario_direct()
        self.scenario_transport_hop_and_degraded()
        self.scenario_two_person()
        self.switch_policy_to_single_device()
        self.scenario_single_device()
        events, raw_audit = self.export_audit()
        self.assert_audit_evidence(events, raw_audit)
        log("audit export and log/token leak checks passed")


def require_tools():
    for tool in ("docker", "openssl", "ssh", "ssh-keyscan", "ssh-keygen", "python3"):
        if shutil.which(tool) is None:
            fail(f"required host tool {tool!r} is not installed")


def resolve_contract_dir() -> str:
    raw = os.environ.get("SSHCA_CONTRACT_DIR")
    if not raw:
        raw = str(ROOT.parent / "sshCA-center")
    path = Path(raw).resolve()
    if not (path / "models" / "go" / "go.mod").is_file():
        fail(f"contract checkout not found at {path} (set SSHCA_CONTRACT_DIR)")
    os.environ["SSHCA_CONTRACT_DIR"] = str(path)
    return str(path)


def check_contract_pin(contract_dir: str):
    proc = subprocess.run(
        ["python3", str(ROOT / "scripts" / "check_contract_pin.py"),
         "--contract-dir", contract_dir],
        text=True, capture_output=True, timeout=60,
    )
    if proc.returncode != 0:
        sys.stderr.write(REDACTOR.redact(proc.stdout + proc.stderr))
        fail("contract checkout does not match the CI-pinned tag")


def allocate_ports():
    names = [
        "SSHCA_COMPOSE_CA_PORT", "SSHCA_COMPOSE_PG_PORT",
        "SSHCA_COMPOSE_OPENBAO_PORT", "SSHCA_COMPOSE_IDP_PORT",
        "SSHCA_COMPOSE_SSH_PORT", "SSHCA_COMPOSE_HOP_SSH_PORT",
    ]
    still_missing = list(names)
    for name in names:
        if os.environ.get(name):
            try:
                int(os.environ[name])
            except ValueError:
                fail(f"{name} must be an integer port")
            still_missing.remove(name)
    used: set[int] = set()
    for name in names:
        raw = os.environ.get(name)
        if not raw:
            continue
        port = int(raw)
        if port in used:
            fail(f"duplicate loopback port {port} assigned to {name}")
        used.add(port)
    held: list[socket.socket] = []
    try:
        for name in still_missing:
            while True:
                sock = socket.socket()
                try:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
                except Exception:
                    sock.close()
                    raise
                if port in used:
                    sock.close()
                    continue
                used.add(port)
                held.append(sock)
                os.environ[name] = str(port)
                break
    finally:
        for sock in held:
            sock.close()


def main() -> int:
    status = 0
    leak_failed = False
    tmp: Path | None = None
    runner: ComposeRunner | None = None
    harness: Harness | None = None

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
        tmp = Path(tempfile.mkdtemp(prefix="sshca-compose-e2e.", dir=os.environ.get("TMPDIR", "/tmp")))
        os.chmod(tmp, 0o700)
        runner = ComposeRunner(contract_dir)
        harness = Harness(runner, tmp)
        harness.run()
        log(f"passed (project {PROJECT})")
    except SystemExit as exc:
        status = int(exc.code) if isinstance(exc.code, int) else 1
    except LeakScanError as exc:
        leak_failed = True
        sys.stderr.write(f"compose e2e: {REDACTOR.redact(str(exc))}\n")
        status = 1
    except E2EError as exc:
        leak_failed = harness is not None and harness.skip_diagnostic_logs
        sys.stderr.write(f"compose e2e: {REDACTOR.redact(str(exc))}\n")
        status = 1
    except Exception as exc:  # keep diagnostics terse; never dump secret state
        leak_failed = harness is not None and harness.skip_diagnostic_logs
        sys.stderr.write(
            f"compose e2e: unexpected {type(exc).__name__}: {REDACTOR.redact(str(exc))}\n"
        )
        status = 1
    finally:
        if harness is not None and harness.skip_diagnostic_logs:
            leak_failed = True
        skip_logs = leak_failed or os.environ.get("SKIP_DIAGNOSTIC_LOGS") == "1"
        if status != 0 and runner is not None:
            sys.stderr.write(f"compose e2e: FAILED, collecting diagnostics for project {PROJECT}\n")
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
                sys.stderr.write(f"compose e2e: SSHCA_COMPOSE_KEEP=1, keeping project {PROJECT}\n")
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

"""
mitmproxy addon used for the Allsafe certificate-pinning lab.
Logs every intercepted flow (request line, headers, response, bodies and
server certificate details) to a plain-text log so the interception can be
proven without relying on the mitmproxy UI.

Usage:
    mitmdump --listen-host 0.0.0.0 --listen-port 8080 \
        -s mitm_addon.py -w flows.mitm
        (optionally set MITM_FLOW_LOG=/path/flows.log)
"""
import base64
import hashlib
import os
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from mitmproxy import ctx, http

LOG_PATH = os.environ.get("MITM_FLOW_LOG", "mitm_flows.log")


def _write(text: str) -> None:
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(text + "\n")


def _spki_sha256(cert) -> str:
    try:
        der = cert.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return "sha256/" + base64.b64encode(hashlib.sha256(der).digest()).decode()
    except Exception as exc:  # pragma: no cover - diagnostic helper
        return f"<unavailable: {exc}>"


def tls_clienthello(data):
    _write(f"[TLS] SNI={data.client_hello.sni}")


def request(flow: http.HTTPFlow) -> None:
    ts = datetime.now(timezone.utc).isoformat()
    req = flow.request
    _write(
        f"\n===== {ts} INTERCEPTED REQUEST ====="
        "\n"
        f"{req.method} {req.scheme}://{req.host}{req.port or ''}{req.path}"
        f"\nClient: {flow.client_conn.peername}"
        f"\nHTTP/{req.http_version}"
        + "".join(f"\n{name}: {value}" for name, value in req.headers.items())
    )


def response(flow: http.HTTPFlow) -> None:
    resp = flow.response
    lines = [
        f"===== INTERCEPTED RESPONSE =====",
        f"Status: {resp.status_code} {resp.reason}",
    ]
    lines += [f"{name}: {value}" for name, value in resp.headers.items()]
    try:
        body = resp.get_text(strict=False)
        if body is not None:
            snippet = body if len(body) <= 4096 else body[:4096] + "\n...<truncated>"
            lines += ["", "----- Response body -----", snippet]
    except Exception as exc:  # pragma: no cover
        lines.append(f"<body unavailable: {exc}>")
    try:
        cert = resp.certificate_list[0]
        lines += [
            "",
            "----- Server leaf certificate -----",
            f"Subject: {cert.subject}",
            f"Issuer: {cert.issuer}",
            f"SPKI: {_spki_sha256(cert)}",
        ]
    except Exception:
        pass
    _write("\n".join(lines))

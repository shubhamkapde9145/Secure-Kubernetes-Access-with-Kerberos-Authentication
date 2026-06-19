#!/usr/bin/env python3
"""
Kerberos Webhook Token Authenticator for Kubernetes
=====================================================
Implements the Kubernetes Webhook Token Authentication contract
(authentication.k8s.io/v1 TokenReview). kube-apiserver POSTs an
opaque bearer token here; this service treats that token as a
base64-encoded SPNEGO blob, validates it against its own Kerberos
keytab using GSSAPI, and returns the authenticated principal +
group mapping back to kube-apiserver.

Run with:
    KRB5_KTNAME=/etc/kubernetes/kerberos/k8s-api.keytab \
    python3 kerberos_webhook_authenticator.py

Requires: pip3 install gssapi
"""

import base64
import json
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer

import gssapi

# --- Configuration -----------------------------------------------------

SERVICE_PRINCIPAL = "HTTP/k8s-api.example.com@EXAMPLE.COM"
LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 9443
TLS_CERT = "/etc/kubernetes/kerberos-webhook-tls/tls.crt"
TLS_KEY = "/etc/kubernetes/kerberos-webhook-tls/tls.key"

# Static principal -> Kubernetes group mapping.
# Replace with a real LDAP/AD group lookup in production.
GROUP_MAP = {
    "alice@EXAMPLE.COM": ["k8s-admins"],
    "bob@EXAMPLE.COM": ["k8s-viewers"],
}

# --- GSSAPI setup --------------------------------------------------------

_service_name = gssapi.Name(SERVICE_PRINCIPAL, gssapi.NameType.kerberos_principal)
_server_creds = gssapi.Credentials(usage="accept", name=_service_name)


def validate_spnego_token(token_b64: str):
    """
    Attempt to accept a base64-encoded SPNEGO token using this
    service's Kerberos keytab. Returns the authenticated principal
    name on success, or raises an exception on failure.
    """
    spnego_bytes = base64.b64decode(token_b64)
    ctx = gssapi.SecurityContext(creds=_server_creds, usage="accept")
    ctx.step(spnego_bytes)
    if not ctx.complete:
        raise RuntimeError("GSSAPI context negotiation incomplete")
    return str(ctx.initiator_name)


# --- HTTP handler --------------------------------------------------------

class TokenReviewHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/authenticate":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)

        try:
            review = json.loads(body)
            token_b64 = review["spec"]["token"]
        except (KeyError, json.JSONDecodeError):
            self._respond(self._unauthenticated_response("malformed TokenReview request"))
            return

        try:
            principal = validate_spnego_token(token_b64)
            groups = GROUP_MAP.get(principal, ["k8s-users"])
            self._respond(self._authenticated_response(principal, groups))
        except Exception as exc:  # noqa: BLE001 - want to catch all GSSAPI failures
            self._respond(self._unauthenticated_response(str(exc)))

    def _authenticated_response(self, principal, groups):
        return {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "status": {
                "authenticated": True,
                "user": {
                    "username": principal,
                    "groups": groups,
                },
            },
        }

    def _unauthenticated_response(self, reason):
        return {
            "apiVersion": "authentication.k8s.io/v1",
            "kind": "TokenReview",
            "status": {
                "authenticated": False,
                "error": reason,
            },
        }

    def _respond(self, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        # Keep webhook logs concise; this still goes to systemd journal.
        print("[kerberos-webhook] " + (fmt % args))


def main():
    httpd = HTTPServer((LISTEN_HOST, LISTEN_PORT), TokenReviewHandler)
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.load_cert_chain(certfile=TLS_CERT, keyfile=TLS_KEY)
    httpd.socket = ssl_context.wrap_socket(httpd.socket, server_side=True)
    print(f"[kerberos-webhook] listening on https://{LISTEN_HOST}:{LISTEN_PORT}/authenticate")
    httpd.serve_forever()


if __name__ == "__main__":
    main()

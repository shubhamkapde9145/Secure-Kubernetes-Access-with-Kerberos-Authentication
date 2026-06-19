#!/usr/bin/env python3
"""
Kerberos kubectl exec-credential plugin
========================================
Invoked automatically by kubectl (per the kubeconfig `exec` block)
on every API call. Assumes the user has already run `kinit` and
has a valid Ticket Granting Ticket cached. Requests a fresh Kerberos
Service Ticket for the Kubernetes API's service principal, wraps it
as a SPNEGO token, and prints it as a Kubernetes ExecCredential so
kubectl can send it as a Bearer token.

Install:
    sudo cp kerberos_exec_plugin.py /usr/local/bin/kerberos-exec-plugin.py
    sudo chmod +x /usr/local/bin/kerberos-exec-plugin.py

Requires: pip3 install gssapi
"""

import base64
import json
import sys

import gssapi

SERVICE_PRINCIPAL = "HTTP/k8s-api.example.com@EXAMPLE.COM"


def get_spnego_token() -> str:
    name = gssapi.Name(SERVICE_PRINCIPAL, gssapi.NameType.kerberos_principal)
    ctx = gssapi.SecurityContext(name=name, usage="initiate")
    token = ctx.step(b"")
    if token is None:
        raise RuntimeError("GSSAPI did not return a SPNEGO token - is the TGT valid? Run `kinit` first.")
    return base64.b64encode(token).decode("ascii")


def main():
    try:
        token = get_spnego_token()
    except Exception as exc:  # noqa: BLE001
        sys.stderr.write(f"[kerberos-exec-plugin] failed to obtain Kerberos ticket: {exc}\n")
        sys.stderr.write("Hint: run `kinit <your-principal>@EXAMPLE.COM` and retry.\n")
        sys.exit(1)

    credential = {
        "apiVersion": "client.authentication.k8s.io/v1",
        "kind": "ExecCredential",
        "status": {
            "token": token,
        },
    }
    print(json.dumps(credential))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Exercise HTTPS artifact admission and the shipped native verifier with a disposable signer."""

import functools
import hashlib
import http.server
import importlib.util
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from test_gateway_access import IMAGE, gateway, serve


def openssl(*args):
    subprocess.run(["/usr/bin/openssl", *args], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True)


def artifact_for(reference):
    return hashlib.sha256(reference.encode()).hexdigest() + ".sig"


def verify(reader, directory):
    hostname = "signatures.example.com"
    certificate, tls_key = directory / "tls.pem", directory / "tls-key.pem"
    signing_key, public_key = directory / "signer.pem", directory / "signer.pub"
    tls_config = directory / "tls.cnf"
    tls_config.write_text(f"""[req]
prompt=no
distinguished_name=dn
x509_extensions=extensions
[dn]
CN={hostname}
[extensions]
basicConstraints=critical,CA:TRUE
keyUsage=critical,digitalSignature,keyCertSign
subjectKeyIdentifier=hash
subjectAltName=DNS:{hostname}
""")
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-config", tls_config, "-keyout", tls_key, "-out", certificate)
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", signing_key)
    openssl("pkey", "-in", signing_key, "-pubout", "-out", public_key)
    artifacts = directory / "releases"
    artifacts.mkdir()
    message = directory / "message"
    message.write_text(f"aspis-image-signature-v1\n{IMAGE}\n")
    signature = artifacts / artifact_for(IMAGE)
    openssl("dgst", "-sha256", "-sign", signing_key, "-out", signature, message)
    changed = IMAGE[:-1] + "b"
    (artifacts / artifact_for(changed)).write_bytes(signature.read_bytes())

    # The test uses a private TLS listener. Production denies routing to loopback.
    source = Path(__file__).resolve().parents[1] / "network/egress-proxy.py"
    spec = importlib.util.spec_from_file_location("aspis_egress", source)
    egress = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(egress)
    allowed = directory / "hosts"
    allowed.write_text(hostname + "\n")
    proxy_socket = str(directory / "proxy.sock")
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.load_cert_chain(certificate, tls_key)
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=artifacts)

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as host, egress.Proxy(proxy_socket, allowed) as proxy:
        host.socket = tls_context.wrap_socket(host.socket, server_side=True)
        serve(host)
        serve(proxy)
        try:
            verifier = gateway.PromotionSignatures(proxy_socket, f"https://{hostname}", reader, public_key)
            verifier.tls = ssl.create_default_context(cafile=certificate)
            with patch.object(egress, "dial_public", side_effect=lambda _: socket.create_connection(host.server_address)):
                verifier.verify(IMAGE)
                for rejected in (changed, IMAGE[:-1] + "c"):
                    try:
                        verifier.verify(rejected)
                    except gateway.Denied as error:
                        if error.reason != "image_signature":
                            raise
                    else:
                        raise AssertionError("an invalid or missing signature was admitted")
        finally:
            proxy.shutdown()
            host.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="aspis-signatures.") as path:
        verify(Path(sys.argv[1]).resolve(strict=True), Path(path))
    print("The HTTPS signature path accepted the signed digest and rejected a changed or unsigned digest.")

#!/usr/bin/env python3
"""Check a running Baihua entry using an explicit private trust root."""

import argparse
import socket
import subprocess
from urllib.parse import urlsplit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", help="Network address and port, such as 127.0.0.1:2424")
    parser.add_argument("hostname", help="Server name in the certificate")
    parser.add_argument("root_certificate")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--path", default="/greet")
    parser.add_argument("--expected-status", type=int, default=200)
    parser.add_argument("--expected-body", default='"server_identity":"baihua"')
    arguments = parser.parse_args()
    endpoint = urlsplit(f"//{arguments.address}")
    if not endpoint.hostname or not endpoint.port:
        parser.error("address must contain a host and a port")

    def connect(
        *,
        version="-tls1_3",
        groups="X25519MLKEM768",
        signature="mldsa44",
        cipher="TLS_AES_256_GCM_SHA384",
        identity=arguments.hostname,
        server_name=arguments.hostname,
        trust=True,
    ):
        command = [
            arguments.openssl, "s_client", "-connect", arguments.address,
            "-servername", server_name, "-verify_hostname", identity,
            "-verify_return_error", "-no-CAfile", "-no-CApath", "-no-CAstore",
            version, "-groups", groups, "-sigalgs", signature,
            "-ciphersuites", cipher, "-brief", "-ign_eof",
        ]
        if trust:
            command += ["-CAfile", arguments.root_certificate]
        request = (
            f"GET {arguments.path} HTTP/1.1\r\nHost: {arguments.hostname}\r\n"
            "Connection: close\r\n\r\n"
        )
        return subprocess.run(command, input=request, capture_output=True, text=True, timeout=15)

    result = connect()
    expected_parameters = (
        "Protocol version: TLSv1.3",
        "Ciphersuite: TLS_AES_256_GCM_SHA384",
        "Verification: OK",
        "X25519MLKEM768",
        "mldsa44",
    )
    if (
        result.returncode
        or not result.stdout.startswith(f"HTTP/1.1 {arguments.expected_status} ")
        or arguments.expected_body not in result.stdout
        or any(parameter.casefold() not in result.stderr.casefold() for parameter in expected_parameters)
    ):
        raise SystemExit(f"Authenticated post-quantum request failed:\n{result.stdout}\n{result.stderr}")
    print(result.stderr.strip())

    with socket.create_connection((endpoint.hostname, endpoint.port), timeout=5) as connection:
        connection.sendall(
            f"GET {arguments.path} HTTP/1.1\r\nHost: {arguments.hostname}\r\nConnection: close\r\n\r\n".encode()
        )
        with connection.makefile("rb") as response:
            status = response.readline().split()
    if status and status[1:2] != [b"400"]:
        raise SystemExit("The entry did not reject the unencrypted request.")
    print("Rejected an unencrypted request")

    rejection_cases = (
        ("classical group", {"groups": "X25519"}, "alert"),
        ("standalone post-quantum group", {"groups": "MLKEM768"}, "alert"),
        ("classical signature", {"signature": "ecdsa_secp256r1_sha256"}, "alert"),
        ("different cipher", {"cipher": "TLS_AES_128_GCM_SHA256"}, "alert"),
        ("older protocol", {"version": "-tls1_2", "groups": "X25519",
                            "signature": "ecdsa_secp256r1_sha256"}, "alert protocol version"),
        ("wrong identity", {"identity": "wrong.invalid"}, "hostname mismatch"),
        ("wrong server name", {"server_name": "wrong.invalid"}, "unrecognized name"),
        ("untrusted certificate", {"trust": False}, "unable to get local issuer certificate"),
    )
    for name, overrides, expected_error in rejection_cases:
        result = connect(**overrides)
        if result.returncode == 0 or result.stdout or expected_error not in result.stderr.lower():
            raise SystemExit(f"Unexpected result for {name}:\n{result.stderr}")
        print(f"Rejected {name} ({expected_error})")


if __name__ == "__main__":
    main()

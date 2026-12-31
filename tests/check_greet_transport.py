#!/usr/bin/env python3
"""Check the public plaintext greeting with production transport enforcement."""

import argparse
import ipaddress
from urllib.parse import urlsplit

import requests

from run_tests import TestRun


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host_address", help="A non-loopback address assigned to this host")
    arguments = parser.parse_args()
    address = ipaddress.ip_address(arguments.host_address)
    if address.version != 4 or address.is_loopback or address.is_unspecified:
        parser.error("Provide a non-loopback version 4 host address.")
    test_run = TestRun()
    try:
        test_run.environment["BAIHUA_REQUIRE_ENCRYPTED_TRANSPORT"] = "true"
        test_run.environment["BIND_HOST"] = "0.0.0.0"
        test_run.prepare_mail_certificates()
        test_run.start_database()
        test_run.start_local_mail()
        test_run.start_local_server()
        port = urlsplit(test_run.server_url).port
        base_address = f"http://{address}:{port}"
        with requests.Session() as client:
            client.trust_env = False
            response = client.get(
                f"{base_address}/greet?probe=plaintext",
                headers={"X-Forwarded-Proto": "http", "X-Baihua-Proxy-Secret": "invalid"},
                timeout=5,
                allow_redirects=False,
            )
            assert response.status_code == 200, response.text
            assert response.json()["data"]["server_identity"] == "baihua"
            for path in ("/greet/extra", "/api/v1/user/me"):
                response = client.get(f"{base_address}{path}", timeout=5)
                assert response.status_code == 400, response.text
                assert response.json()["code"] == "BAD_REQUEST_ERROR"
        print("Public plaintext greeting succeeds with production transport enforcement.")
        print("Other paths still require authenticated encrypted transport.")
    finally:
        test_run.cleanup()


if __name__ == "__main__":
    main()

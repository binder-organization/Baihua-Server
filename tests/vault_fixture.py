"""A test-only Unix socket implementing the Transit data-key contract."""

import base64
import json
import os
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingUnixStreamServer
from threading import Event, Lock, Thread


class TransitFixture:
    def __init__(self, directory):
        self.socket = Path(directory) / "transit.sock"
        self.failure = Path(directory) / "transit-unavailable"
        self.rejected_request = Event()
        self.keys = {}
        self.calls = 0
        self.delay_seconds = 0
        self.version = 1
        self.lock = Lock()
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_arguments):
                pass

            def do_POST(self):
                with fixture.lock:
                    fixture.calls += 1
                time.sleep(fixture.delay_seconds)
                if fixture.failure.exists():
                    fixture.rejected_request.set()
                    self.send_error(503)
                    return
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                with fixture.lock:
                    if self.path == "/v1/transit/datakey/plaintext/baihua":
                        key = base64.b64encode(os.urandom(32)).decode()
                        wrapped = f"vault:v{fixture.version}:" + base64.b64encode(os.urandom(32)).decode()
                        fixture.keys[wrapped] = (request["context"], key)
                        response = {"plaintext": key, "ciphertext": wrapped}
                    elif self.path == "/v1/transit/decrypt/baihua":
                        stored = fixture.keys.get(request["ciphertext"])
                        if stored is None or stored[0] != request["context"]:
                            self.send_error(400)
                            return
                        response = {"plaintext": stored[1]}
                    elif self.path == "/v1/transit/rewrap/baihua":
                        stored = fixture.keys.get(request["ciphertext"])
                        if stored is None or stored[0] != request["context"] or request["key_version"] > fixture.version:
                            self.send_error(400)
                            return
                        wrapped = f"vault:v{request['key_version']}:" + base64.b64encode(os.urandom(32)).decode()
                        fixture.keys[wrapped] = stored
                        response = {"ciphertext": wrapped}
                    else:
                        self.send_error(404)
                        return
                encoded = json.dumps({"data": response}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self.server = ThreadingUnixStreamServer(str(self.socket), Handler)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

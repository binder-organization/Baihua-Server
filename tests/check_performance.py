#!/usr/bin/env python3
"""Measure synthetic history, fanout, downloads and occupied upload connections."""

import argparse
import concurrent.futures
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import threading
import time
from contextlib import ExitStack, closing
from pathlib import Path

import psycopg2
import requests

from chat_client import _recv_until, _register_and_login, _ws_connect, authorization, send_message
from conftest import MailCapture, VerifyingSession
from run_tests import PROJECT_ROOT, TestRun, log


class PerformanceRun(TestRun):
    def __init__(self):
        super().__init__()
        self.overlay = self.temporary_directory / "statistics.json"
        self.overlay.write_text(json.dumps({"services": {"database": {"command": [
            "postgres", "-c", "shared_preload_libraries=pg_stat_statements",
            "-c", "pg_stat_statements.track=all"]}}}))

    def compose_command(self, *arguments):
        return super().compose_command("-f", str(self.overlay), *arguments)

    def write_server_configuration(self, port, host="127.0.0.1"):
        super().write_server_configuration(port, host)
        path = self.temporary_directory / "app" / "config.toml"
        text = path.read_text().replace("request_timeout_secs = 2", "request_timeout_secs = 30")
        text = text.replace("maximum_concurrent_uploads_per_user = 1", "maximum_concurrent_uploads_per_user = 2")
        text = text.replace("maximum_concurrent_uploads = 2", "maximum_concurrent_uploads = 8")
        text = text.replace("upload_idle_timeout_secs = 4", "upload_idle_timeout_secs = 30")
        text = text.replace("upload_maximum_duration_secs = 6", "upload_maximum_duration_secs = 60")
        text += "[websocket]\nmessage_rate_limit = 10000\nheartbeat_interval_secs = 60\n"
        path.write_text(text)


def connect(fixture):
    admin = fixture.database_admin_parameters()
    connection = psycopg2.connect(host=fixture.environment["POSTGRES_HOST"],
        port=fixture.environment["POSTGRES_PORT"], dbname=fixture.environment["POSTGRES_DB"], **admin)
    connection.autocommit = True
    return connection


def counters(connection, fixture):
    with connection.cursor() as cursor:
        cursor.execute("SELECT COALESCE(sum(calls), 0), COALESCE(sum(total_exec_time), 0) "
                       "FROM pg_stat_statements WHERE userid = (SELECT oid FROM pg_roles WHERE rolname = %s)",
                       (fixture.environment["POSTGRES_USER"],))
        calls, milliseconds = cursor.fetchone()
    return int(calls), float(milliseconds), fixture.vault_fixture.calls


def measure(connection, fixture, operation):
    before = counters(connection, fixture)
    started = time.monotonic()
    operation()
    elapsed = (time.monotonic() - started) * 1000
    after = counters(connection, fixture)
    return {"milliseconds": round(elapsed, 3), "database_calls": after[0] - before[0],
            "database_execution_milliseconds": round(after[1] - before[1], 3),
            "transit_calls": after[2] - before[2]}


def samples(connection, fixture, operation):
    cold = measure(connection, fixture, operation)
    warm = [measure(connection, fixture, operation) for _ in range(5)]
    return {"first_request": cold, "warm_samples": warm,
            "median_milliseconds": statistics.median(item["milliseconds"] for item in warm),
            "maximum_milliseconds": max(item["milliseconds"] for item in warm)}


def history_data(fixture, client, token, mode, kind):
    response = client.post(f"{fixture.server_url}/api/v1/chat/rooms", headers=authorization(token),
                           json={"name": "Performance", "encryption_mode": mode})
    assert response.status_code == 201, response.text
    room = response.json()["data"]["id"]
    address = f"{fixture.server_url}/api/v1/chat/rooms/{room}"
    with closing(_ws_connect(fixture.server_url.replace("http", "ws"), token)) as connection:
        _recv_until(connection, "connected")
        target = send_message(connection, room, content="Repeated quote target")
        for _index in range(100):
            if kind == "attachments":
                data = b"Synthetic performance attachment"
                response = client.post(address + "/files", headers=authorization(token),
                    files={"file": ("sample.txt", data)}, data={"sha256": hashlib.sha256(data).hexdigest()})
                assert response.status_code == 201, response.text
            else:
                quote = {"message_id": target["id"], "range": {"start": 0, "end": 4}} if kind == "quotes" else None
                message = send_message(connection, room, quote, content="Synthetic performance message")
                if kind == "reactions":
                    response = client.put(address + f"/messages/{message['id']}/reactions",
                        headers=authorization(token), json={"emoji": "😀"})
                    assert response.status_code == 200, response.text
    return address


def create_room_address(fixture, client, token, name):
    response = client.post(f"{fixture.server_url}/api/v1/chat/rooms", headers=authorization(token),
                           json={"name": name})
    assert response.status_code == 201, response.text
    return f"{fixture.server_url}/api/v1/chat/rooms/{response.json()['data']['id']}"


def run_download(fixture, client, connection, token, address):
    content = os.urandom(1024 * 1024)
    response = client.post(address + "/files", headers=authorization(token),
        files={"file": ("download.bin", content)}, data={"sha256": hashlib.sha256(content).hexdigest()})
    assert response.status_code == 201
    file_address = fixture.server_url + response.json()["data"]["file"]["download_url"]
    def download():
        response = client.get(file_address, headers=authorization(token))
        assert response.status_code == 200 and response.content == content
    return samples(connection, fixture, download)


def run_histories(fixture, client, connection, token, datasets):
    report = []
    for mode, kind, address in datasets:
        for limit in (10, 50, 100):
            def read():
                response = client.get(address + "/messages", headers=authorization(token), params={"limit": limit})
                assert response.status_code == 200, (mode, kind, limit, response.status_code)
                assert len(response.json()["data"]["messages"]) == limit
            fixture.vault_fixture.delay_seconds = 0.003
            record = samples(connection, fixture, read)
            record.update(mode=mode, dataset=kind, page_size=limit)
            report.append(record)
    fixture.vault_fixture.delay_seconds = 0
    return report


def run_fanout(fixture, client, connection, token, address):
    report = []
    room = address.rsplit("/", 1)[1]
    recipients = []
    for _index in range(50):
        recipient, user = _register_and_login(client, fixture.server_url, prefix="fanout")
        with connection.cursor() as cursor:
            cursor.execute("INSERT INTO room_members (room_id, user_id, role) SELECT %s, id, 'member' FROM users WHERE username = %s",
                           (room, user["username"]))
        recipients.append(recipient)
    for count, distinct_accounts in ((1, True), (10, True), (50, True), (50, False)):
        with ExitStack() as stack:
            receivers = [stack.enter_context(closing(_ws_connect(fixture.server_url.replace("http", "ws"),
                         recipients[index] if distinct_accounts else token))) for index in range(count)]
            for receiver in receivers:
                _recv_until(receiver, "connected")
            sender = stack.enter_context(closing(_ws_connect(fixture.server_url.replace("http", "ws"), token)))
            _recv_until(sender, "connected")
            def deliver():
                message = send_message(sender, room, content="Fanout sample")
                for receiver in receivers:
                    _recv_until(receiver, "new_message", matches=lambda event: event["data"]["id"] == message["id"])
            record = samples(connection, fixture, deliver)
            record["receiving_connections"] = count
            record["distinct_accounts"] = count if distinct_accounts else 1
            report.append(record)
    return report


def run_upload_load(fixture, client, connection, token, address):
    accounts = [_register_and_login(client, fixture.server_url, prefix="load")[0] for _ in range(4)]
    destinations = []
    for account in accounts:
        response = client.post(f"{fixture.server_url}/api/v1/chat/rooms", headers=authorization(account),
                               json={"name": "Upload load"})
        assert response.status_code == 201
        destinations.append(f"{fixture.server_url}/api/v1/chat/rooms/{response.json()['data']['id']}/files")
    report = []
    for count in (0, 2, 4, 8):
        release = threading.Event()
        entered = [threading.Event() for _ in range(count)]
        def upload(index):
            content = os.urandom(65536)
            prepared = requests.Request("POST", destinations[index // 2],
                files={"file": ("load.bin", content)}, data={"sha256": hashlib.sha256(content).hexdigest()}).prepare()
            def body():
                yield prepared.body[:-128]
                entered[index].set()
                assert release.wait(25)
                yield prepared.body[-128:]
            response = requests.post(destinations[index // 2], data=body(), timeout=30, headers={
                **authorization(accounts[index // 2]), "Content-Type": prepared.headers["Content-Type"]})
            assert response.status_code == 201, response.text
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            pending = [executor.submit(upload, index) for index in range(count)]
            try:
                for event in entered:
                    assert event.wait(5)
                deadline = time.monotonic() + 5
                while count:
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT count(*) FROM pg_stat_activity WHERE usename = %s AND state = 'idle in transaction'",
                                       (fixture.environment["POSTGRES_USER"],))
                        if cursor.fetchone()[0] >= count:
                            break
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
                def history():
                    response = client.get(address + "/messages", headers=authorization(token))
                    assert response.status_code == 200
                record = samples(connection, fixture, history)
                with connection.cursor() as cursor:
                    cursor.execute("SELECT state, wait_event_type, count(*) FROM pg_stat_activity "
                                   "WHERE usename = %s GROUP BY state, wait_event_type", (fixture.environment["POSTGRES_USER"],))
                    record["database_connection_states"] = cursor.fetchall()
                record["uploads"] = count
                report.append(record)
            finally:
                release.set()
            for future in pending:
                future.result()
    return report


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    fixture = PerformanceRun()
    report = {"platform": platform.platform(), "machine": platform.machine(),
              "head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
              "configuration": {"pool_maximum": 20, "uploads_maximum": 8,
                                "transit_delay_seconds": 0.003, "download_mebibits_per_second": 8},
              "limitations": ["Five warm samples support a median, not a tail percentile.",
                              "First request is not an operating-system cold-cache measurement.",
                              "Database statement counts include triggers and concurrent background work.",
                              "Connection states do not measure client-side pool acquisition wait.",
                              "Fanout covers distinct accounts and shared-account connections; no production capacity claim."]}
    try:
        fixture.prepare_mail_certificates()
        fixture.start_database()
        fixture.start_local_mail()
        fixture.start_local_vault()
        fixture.start_local_server()
        with closing(connect(fixture)) as connection, VerifyingSession(fixture.server_url, MailCapture(fixture.mail_messages_directory)) as client:
            with connection.cursor() as cursor:
                cursor.execute("CREATE EXTENSION pg_stat_statements")
            token, _user = _register_and_login(client, fixture.server_url, prefix="performance")
            datasets = [(mode, kind, history_data(fixture, client, token, mode, kind))
                        for mode in ("ordinary", "server_managed")
                        for kind in ("text", "quotes", "attachments", "reactions")]
            if arguments.baseline_binary:
                fixture.stop_process(fixture.server_process)
                shutil.copy2(arguments.baseline_binary, fixture.temporary_directory / "baihua-server")
                fixture.launch_server()
                report["baseline_history"] = run_histories(fixture, client, connection, token, datasets)
                report["baseline_fanout"] = run_fanout(
                    fixture, client, connection, token,
                    create_room_address(fixture, client, token, "Fanout baseline"),
                )
                report["baseline_upload_load"] = run_upload_load(
                    fixture, client, connection, token, datasets[0][2],
                )
                report["baseline_download_one_mebibyte"] = run_download(
                    fixture, client, connection, token,
                    create_room_address(fixture, client, token, "Download baseline"),
                )
                fixture.stop_process(fixture.server_process)
                shutil.copy2(PROJECT_ROOT / "target/debug/baihua-server", fixture.temporary_directory / "baihua-server")
                fixture.launch_server()
            report["current_history"] = run_histories(fixture, client, connection, token, datasets)
            report["current_fanout"] = run_fanout(
                fixture, client, connection, token,
                create_room_address(fixture, client, token, "Fanout current"),
            )
            report["current_upload_load"] = run_upload_load(
                fixture, client, connection, token, datasets[0][2],
            )
            report["current_download_one_mebibyte"] = run_download(
                fixture, client, connection, token,
                create_room_address(fixture, client, token, "Download current"),
            )
            fixture.vault_fixture.failure.touch()
            response = client.get(datasets[4][2] + "/messages", headers=authorization(token))
            assert response.status_code == 503
            assert client.get(datasets[0][2] + "/messages", headers=authorization(token)).status_code == 200
            fixture.vault_fixture.failure.unlink()
        report["completed"] = True
    finally:
        fixture.cleanup()
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        arguments.output.write_text(json.dumps(report, indent=2) + "\n")
    log(f"Performance measurements saved to {arguments.output}")


if __name__ == "__main__":
    run()

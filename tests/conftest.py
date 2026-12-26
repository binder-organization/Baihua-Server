import os
import re
import time
from collections import defaultdict
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlsplit

import pytest
import requests

from suite_contract import allowed_skip, case_name, complete, validate_selection, write_results


CASES = pytest.StashKey[dict]()


def pytest_collection_finish(session):
    if not os.environ.get("BAIHUA_TEST_REPORT_DIRECTORY"):
        return
    selected = {}
    for item in session.items:
        case = case_name(item)
        label = case.split(" ", 1)[0]
        suffix = ""
        if hasattr(item, "callspec"):
            suffix = "[" + ",".join(str(index) for index in item.callspec.indices.values()) + "]"
        if case in selected:
            raise pytest.UsageError(f"Duplicate case {label}")
        selected[case] = {"name": label, "suffix": suffix, "outcomes": {}, "seconds": {}}
    session.config.stash[CASES] = selected
    if os.environ.get("BAIHUA_TEST_FULL_SUITE"):
        required = Path(__file__).with_name("required_cases.txt").read_text(encoding="utf-8").splitlines()
        try:
            validate_selection(selected.keys(), required)
        except ValueError as error:
            raise pytest.UsageError(str(error)) from error


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_makereport(item, call):
    report = yield
    records = item.config.stash.get(CASES, None)
    if records is None:
        return report
    case = case_name(item)
    record = records[case]
    mode = os.environ.get("BAIHUA_TEST_FULL_SUITE")
    if (mode or item.get_closest_marker("smoke")) and (report.skipped or hasattr(report, "wasxfail")):
        reason = report.longrepr[2] if isinstance(report.longrepr, tuple) else ""
        if hasattr(report, "wasxfail") or not allowed_skip(
            mode, case, report.when, reason.removeprefix("Skipped: ")
        ):
            report.outcome = "failed"
            report.longrepr = f"Unexpected skip or expected failure in {mode}: {item.nodeid}"
        else:
            record["skip_reason"] = reason.removeprefix("Skipped: ")
    record["outcomes"][report.when] = report.outcome
    record["seconds"][report.when] = round(report.duration, 6)
    return report


def pytest_sessionfinish(session, exitstatus):
    records = session.config.stash.get(CASES, None)
    if records is None:
        return
    if not exitstatus and any(not complete(record["outcomes"]) for record in records.values()):
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
    write_results(Path(os.environ["BAIHUA_TEST_REPORT_DIRECTORY"]), records, session.exitstatus)


@pytest.fixture(scope="session")
def base_url():
    address = os.environ.get("BAIHUA_TEST_BASE_URL")
    if not address:
        pytest.fail("Run tests through tests/run_tests.py or set BAIHUA_TEST_BASE_URL.")
    return address


@pytest.fixture(scope="function")
def session(base_url, mail_capture):
    client = VerifyingSession(base_url, mail_capture)
    yield client
    client.close()


@pytest.fixture(scope="function")
def raw_session():
    client = BoundedSession()
    yield client
    client.close()


@pytest.fixture(scope="session")
def mail_capture():
    directory = os.environ.get("BAIHUA_TEST_MAIL_MESSAGES_DIRECTORY")
    if not directory:
        pytest.fail("Run tests through tests/run_tests.py to capture verification mail.")
    return MailCapture(Path(directory))


class MailCapture:
    def __init__(self, directory):
        self.directory = directory
        self.processed = set()
        self.messages = defaultdict(dict)

    def links_for(self, email_address, endpoint="verify-email"):
        links = []
        for message_path in self.directory.glob("*.eml"):
            if message_path in self.processed:
                continue
            message = BytesParser(policy=policy.default).parsebytes(message_path.read_bytes())
            content = message.get_body(preferencelist=("plain",))
            body = content.get_content() if content is not None else message.get_content()
            for address in message["To"].addresses:
                self.messages[address.addr_spec.lower()][message_path.name] = body
            self.processed.add(message_path)
        for _, body in sorted(self.messages[email_address.lower()].items()):
            match = re.search(
                rf"https://[^\s]+/api/v1/user/{re.escape(endpoint)}\?token=[A-Za-z0-9_-]+",
                body,
            )
            if match:
                links.append(match.group(0))
        return links

    def wait_for_link(self, email_address, count=1, endpoint="verify-email"):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            links = self.links_for(email_address, endpoint)
            if len(links) >= count:
                return links[-1]
            time.sleep(0.05)
        pytest.fail(f"No verification message reached {email_address}.")


def confirm_password_change(client, base_url, mail_capture, email_address):
    from urllib.parse import parse_qs

    link = mail_capture.wait_for_link(email_address, endpoint="confirm-password-change")
    inspection = open_verification_link(client, base_url, link)
    assert inspection.status_code == 200, inspection.text
    token = parse_qs(urlsplit(link).query)["token"][0]
    return client.post(f"{base_url}/api/v1/user/confirm-password-change", json={"token": token})


def open_verification_link(client, base_url, link):
    address = urlsplit(link)
    return client.get(f"{base_url}{address.path}?{address.query}")


class BoundedSession(requests.Session):
    def __init__(self):
        super().__init__()
        self.trust_env = False

    def request(self, method, url, **options):
        options.setdefault("timeout", (5, 30))
        return super().request(method, url, **options)


class VerifyingSession(BoundedSession):
    def __init__(self, base_url, mail_capture):
        super().__init__()
        self.base_url = base_url
        self.mail_capture = mail_capture

    def post(self, url, **kwargs):
        response = super().post(url, **kwargs)
        if url.endswith("/api/v1/user/register") and response.status_code == 201:
            email_address = kwargs["json"]["email"]
            link = self.mail_capture.wait_for_link(email_address)
            verification = open_verification_link(self, self.base_url, link)
            assert verification.status_code == 200, verification.text
        return response


def accept_room_invitations(session, base_url, invitations):
    for invitation in invitations:
        login = session.post(
            f"{base_url}/api/v1/user/login",
            json={"username": invitation["receiver_username"], "password": "Baihua-test-password!"},
        )
        assert login.status_code == 200, login.text
        token = login.json()["data"]["token"]
        accepted = session.post(
            f"{base_url}/api/v1/chat/rooms/invitations/{invitation['id']}/accept",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert accepted.status_code == 200, accepted.text

"""Anonymous relay acceptance tests."""

import base64
import hashlib
import os
import time
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests

from chat_client import _register_and_login


def token():
    return base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")


def authorization(credential):
    return {"Authorization": f"Bearer {credential}"}


@pytest.fixture
def relay_url():
    address = os.environ.get("BAIHUA_TEST_RELAY_URL")
    if not address:
        pytest.skip("Run with the dedicated local anonymous relay fixture.")
    return address + "/api/v1/relay"


def queue(relay_url):
    credentials = {f"{role}_{field}": token() for role in ("send", "receive", "manage") for field in ("credential", "address")}
    created = requests.post(f"{relay_url}/queues", json=credentials, timeout=5)
    assert created.status_code == 201, created.text
    return {**credentials, **created.json()["data"]}


def submission(kind="message", retention=60):
    ciphertext = os.urandom(80)
    return {
        "transaction_identifier": token(), "protocol_version": 1, "suite": "test-suite",
        "kind": kind, "ciphertext": base64.b64encode(ciphertext).decode(),
        "ciphertext_digest": hashlib.sha256(ciphertext).hexdigest(),
        "deletion_credential": token(), "retention_seconds": retention,
        "submitted_at": datetime.now(timezone.utc).isoformat(),
    }


def send(relay_url, target, payload):
    return requests.post(
        f"{relay_url}/send/{target['send_address']}/objects",
        headers=authorization(target["send_credential"]), json=payload, timeout=5,
    )


def receive(relay_url, target, **parameters):
    return requests.get(
        f"{relay_url}/receive/{target['receive_address']}/objects",
        headers=authorization(target["receive_credential"]), params=parameters, timeout=15,
    )


class EncryptedChatTest:
    def test_account_room_cannot_create_anonymous_session(self, session, base_url):
        credential, _ = _register_and_login(session, base_url, prefix="relayaccount")
        response = session.post(
            f"{base_url}/api/v1/chat/rooms", headers=authorization(credential),
            json={"name":"Anonymous", "encryption_mode":"end_to_end"},
        )
        assert response.status_code == 409, response.text

    def test_queue_authorization_idempotency_and_confirmation(self, relay_url):
        target = queue(relay_url)
        other = queue(relay_url)
        message = submission()
        rejected = send(relay_url, {**target, "send_credential": other["send_credential"]}, message)
        assert rejected.status_code == 401
        weak = send(relay_url, target, {**message, "suite": "obsolete"})
        assert weak.status_code == 403, weak.text
        with ThreadPoolExecutor(max_workers=2) as executor:
            responses = list(executor.map(lambda _: send(relay_url, target, message), range(2)))
        assert sorted(response.status_code for response in responses) == [200, 201]
        sequence = responses[0].json()["data"]["sequence"]
        assert responses[1].json()["data"]["sequence"] == sequence
        page = receive(relay_url, target).json()["data"]
        assert page["objects"][0]["ciphertext"] == message["ciphertext"]
        assert len(page["objects"]) == 1
        assert receive(relay_url, other, cursor=page["next_cursor"]).status_code == 400
        confirmation = requests.post(
            f"{relay_url}/receive/{target['receive_address']}/objects/{sequence}/acknowledge",
            headers=authorization(target["receive_credential"]), timeout=5,
        )
        assert confirmation.status_code == 200, confirmation.text
        assert confirmation.json()["data"]["status"] == "received"
        assert receive(relay_url, target).json()["data"]["objects"] == []
        assert send(relay_url, target, message).json()["data"]["status"] == "received"

    def test_attachment_withdrawal_expiry_and_revocation(self, relay_url):
        target = queue(relay_url)
        attachment = submission("attachment")
        result = send(relay_url, target, attachment)
        assert result.status_code == 201, result.text
        sequence = result.json()["data"]["sequence"]
        url = f"{relay_url}/receive/{target['receive_address']}/attachments/{sequence}"
        downloaded = requests.get(url, headers=authorization(target["receive_credential"]), timeout=5)
        assert downloaded.content == base64.b64decode(attachment["ciphertext"])
        withdrawn = requests.delete(
            f"{relay_url}/send/{target['send_address']}/objects/{sequence}",
            headers=authorization(target["send_credential"]),
            json={"deletion_credential":attachment["deletion_credential"]}, timeout=5,
        )
        assert withdrawn.json()["data"]["status"] == "withdrawn"
        assert requests.get(url, headers=authorization(target["receive_credential"]), timeout=5).status_code == 404
        expiring = submission(retention=1)
        assert send(relay_url,target,expiring).status_code == 201
        time.sleep(1.2)
        assert not receive(relay_url,target).json()["data"]["objects"]
        assert send(relay_url,target,expiring).json()["data"]["status"] == "expired"
        assert requests.delete(f"{relay_url}/manage/{target['manage_address']}",
            headers=authorization(target["manage_credential"]), timeout=5).status_code == 200
        assert receive(relay_url,target).status_code == 404

    def test_signed_invitation_and_rotation(self, relay_url, tmp_path):
        import json
        import subprocess

        target = queue(relay_url)
        invitation_address = token()
        invitation_secret = token()
        key = tmp_path / "key.pem"
        public = tmp_path / "public.der"
        payload = tmp_path / "payload"
        signature = tmp_path / "signature"
        openssl = os.environ.get("BAIHUA_TEST_OPENSSL_BINARY", "openssl")
        subprocess.run([openssl, "genpkey", "-algorithm", "ML-DSA-65", "-out", str(key)], check=True, timeout=60)
        subprocess.run([openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER", "-out", str(public)], check=True, timeout=60)
        kem_key = tmp_path / "kem.pem"
        kem_public = tmp_path / "kem.der"
        subprocess.run([openssl, "genpkey", "-algorithm", "ML-KEM-768", "-out", str(kem_key)], check=True, timeout=60)
        subprocess.run([openssl, "pkey", "-in", str(kem_key), "-pubout", "-outform", "DER", "-out", str(kem_public)], check=True, timeout=60)
        bundle = {
            "protocol_version": 1, "suite": "test-suite",
            "identity_key": base64.b64encode(public.read_bytes()[-1952:]).decode(),
            "classical_public_key": base64.b64encode(os.urandom(32)).decode(),
            "encapsulation_public_key": base64.b64encode(kem_public.read_bytes()[-1184:]).decode(),
            "credential_envelope": base64.b64encode(os.urandom(80)).decode(),
        }
        payload.write_text(json.dumps(["baihua-relay-invitation-v1", target["send_address"], invitation_address,
            bundle["protocol_version"], bundle["suite"], bundle["identity_key"], bundle["classical_public_key"],
            bundle["encapsulation_public_key"], bundle["credential_envelope"]], separators=(",", ":")))
        subprocess.run([openssl,"pkeyutl","-sign","-inkey",str(key),"-rawin","-in",str(payload),"-out",str(signature)],check=True, timeout=60)
        bundle["signature"] = base64.b64encode(signature.read_bytes()).decode()
        endpoint = f"{relay_url}/manage/{target['manage_address']}/invitations"
        request = {"invitation_address":invitation_address,"invitation_credential":invitation_secret,
                   "retention_seconds":30,"bundle":bundle}
        rejected = requests.post(endpoint, headers=authorization(target["manage_credential"]),
            json={**request,"bundle":{**bundle,"classical_public_key":base64.b64encode(os.urandom(32)).decode()}},timeout=5)
        assert rejected.status_code == 400, rejected.text
        created = requests.post(endpoint,headers=authorization(target["manage_credential"]),json=request,timeout=5)
        assert created.status_code == 201, created.text
        claim_endpoint = f"{relay_url}/invitations/{invitation_address}/claim"
        claim_credential = token()
        claimed = requests.post(claim_endpoint,headers=authorization(invitation_secret),
            json={"claim_credential":claim_credential},timeout=5)
        assert claimed.status_code == 200, claimed.text
        assert claimed.json()["data"]["bundle"] == bundle
        repeated = requests.post(claim_endpoint,headers=authorization(invitation_secret),
            json={"claim_credential":claim_credential},timeout=5)
        assert repeated.json()["data"] == claimed.json()["data"]
        second = requests.post(claim_endpoint,headers=authorization(invitation_secret),
            json={"claim_credential":token()},timeout=5)
        assert second.status_code == 409, second.text
        replacements = {f"{role}_{field}":token() for role in ("send","receive","manage") for field in ("address","credential")}
        rotation = requests.put(f"{relay_url}/manage/{target['manage_address']}/credentials",
            headers=authorization(target["manage_credential"]),json=replacements,timeout=5)
        assert rotation.status_code == 200,rotation.text
        assert receive(relay_url,target).status_code == 401
        assert receive(relay_url,replacements).status_code == 200

    def test_managed_upgrade_and_downgrade_consent(self, session, base_url):
        from contextlib import closing
        from pathlib import Path
        from chat_client import _ws_connect, _recv_until
        from chat_client import send_message, get_messages

        if not os.environ.get("BAIHUA_TEST_VAULT_FAILURE"):
            pytest.skip("Requires local Transit fixture.")
        first, first_user = _register_and_login(session,base_url,prefix="upgradefirst")
        second, second_user = _register_and_login(session,base_url,prefix="upgradesecond")
        third, third_user = _register_and_login(session,base_url,prefix="upgradethird")
        first_headers, second_headers = authorization(first), authorization(second)
        third_headers = authorization(third)
        rooms = f"{base_url}/api/v1/chat/rooms"
        sent = session.post(f"{rooms}/requests",headers=first_headers,
            json={"receiver_username":second_user["username"],"message":"Private request"})
        assert sent.status_code == 201,sent.text
        accepted = session.post(f"{rooms}/requests/{sent.json()['data']['request_id']}/accept",headers=second_headers)
        assert accepted.status_code == 200, accepted.text
        room = accepted.json()["data"]["room"]["id"]
        endpoint = f"{rooms}/{room}"
        invitation = session.post(
            f"{endpoint}/invitations",
            headers=second_headers,
            json={"usernames": [third_user["username"]]},
        )
        assert invitation.status_code == 201, invitation.text
        joined = session.post(
            f"{rooms}/invitations/{invitation.json()['data']['invitations'][0]['id']}/accept",
            headers=third_headers,
        )
        assert joined.status_code == 200, joined.text
        with closing(_ws_connect(base_url.replace("http","ws"),first)) as connection:
            _recv_until(connection,"connected")
            source = send_message(connection,room,content="upgrade secret")
        reaction = session.put(f"{endpoint}/messages/{source['id']}/reactions",
            headers=first_headers,json={"emoji":"😀"})
        assert reaction.status_code == 200,reaction.text
        unavailable = Path(os.environ["BAIHUA_TEST_VAULT_FAILURE"])
        unavailable.touch()
        try:
            rejected = session.post(f"{endpoint}/encryption/upgrade",headers=second_headers)
            assert rejected.status_code == 503,rejected.text
        finally:
            unavailable.unlink()
        started = session.post(f"{endpoint}/encryption/upgrade",headers=second_headers)
        assert started.status_code == 202,started.text

        def wait_mode(mode):
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                data = session.get(f"{endpoint}/encryption/transition",headers=first_headers).json()["data"]
                if data["status"] == "completed" and data["encryption_mode"] == mode:
                    return data
                assert data["status"] != "failed", data
                time.sleep(0.15)
            pytest.fail(str(data))

        wait_mode("server_managed")
        stored, = get_messages(session,endpoint,first,message_id=source["id"])
        assert stored["content"] == "upgrade secret"
        assert stored["reactions"] == [{"emoji":"😀","count":1,"reacted_by_me":True}]
        downgrade = session.post(f"{endpoint}/encryption/downgrade",headers=second_headers)
        assert downgrade.status_code == 202,downgrade.text
        transition = downgrade.json()["data"]["transition_id"]
        confirmation = f"{endpoint}/encryption/downgrade/{transition}/confirm"
        denied = session.post(confirmation, headers=third_headers)
        assert denied.status_code == 403, denied.text
        result = session.post(confirmation,headers=first_headers)
        assert result.status_code == 202, result.text
        assert result.json()["data"]["remaining_confirmations"] == 0
        wait_mode("ordinary")
        restored, = get_messages(session,endpoint,first,message_id=source["id"])
        assert restored["content"] == "upgrade secret"
        assert restored["reactions"] == stored["reactions"]
        assert session.post(f"{endpoint}/encryption/upgrade",headers=second_headers).status_code == 202
        wait_mode("server_managed")

        left = session.delete(f"{endpoint}/members/{third_user['username']}", headers=third_headers)
        assert left.status_code == 200, left.text
        proposal = session.post(f"{endpoint}/encryption/downgrade", headers=first_headers)
        assert proposal.status_code == 202, proposal.text
        assert proposal.json()["data"]["remaining_confirmations"] == 1
        transition = proposal.json()["data"]["transition_id"]
        confirmed = session.post(
            f"{endpoint}/encryption/downgrade/{transition}/confirm", headers=first_headers
        )
        assert confirmed.status_code == 202, confirmed.text
        assert confirmed.json()["data"]["remaining_confirmations"] == 0
        wait_mode("ordinary")

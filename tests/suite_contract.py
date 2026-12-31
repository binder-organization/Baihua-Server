"""Validate the selected cases and retain only non-sensitive execution metadata."""

import json
import xml.etree.ElementTree as elements
from collections import Counter


RELAY = "Run with the dedicated local anonymous relay fixture."
TRANSIT = "Requires local Transit fixture."
LOCAL_ONLY = {
    "test_encrypted_chat.py::EncryptedChatTest::test_queue_authorization_idempotency_and_confirmation": ("setup", RELAY),
    "test_encrypted_chat.py::EncryptedChatTest::test_attachment_withdrawal_expiry_and_revocation": ("setup", RELAY),
    "test_encrypted_chat.py::EncryptedChatTest::test_signed_invitation_and_rotation": ("setup", RELAY),
    "test_encrypted_chat.py::EncryptedChatTest::test_managed_upgrade_and_downgrade_consent": ("call", TRANSIT),
    "test_files.py::TestFileChat::test_managed_file_uses_ciphertext_and_survives_downgrade": ("call", TRANSIT),
    "test_message_quotes.py::TestMessageQuotes::test_managed_text_quote": ("call", TRANSIT),
    "test_message_editing.py::TestMessageEditingChatTest::test_managed_edit_history_survives_upgrade_and_downgrade": ("call", TRANSIT),
}


def case_name(item):
    group = f"{item.cls.__name__}::" if item.cls else ""
    name = f"{item.path.name}::{group}{item.originalname}"
    if hasattr(item, "callspec"):
        name += " " + json.dumps(item.callspec.params, sort_keys=True, ensure_ascii=False)
    return name


def validate_selection(selected, required):
    counts = Counter(selected)
    if not required or len(set(required)) != len(required):
        raise ValueError("Required case list is empty or contains duplicates.")
    missing = sorted(set(required) - counts.keys())
    duplicate = sorted(name for name, count in counts.items() if count > 1)
    if missing or duplicate:
        raise ValueError(f"Incomplete collection. Missing {missing}, repeated {duplicate}")


def allowed_skip(mode, case, phase, reason):
    return mode == "container" and LOCAL_ONLY.get(case) == (phase, reason)


def complete(phases):
    return (
        phases.get("teardown") == "passed"
        and (
            (phases.get("setup") == "passed" and phases.get("call") in {"passed", "skipped"})
            or (phases.get("setup") == "skipped" and "call" not in phases)
        )
    )


def write_results(directory, cases, exit_status):
    suite = elements.Element("testsuite", name="Baihua", tests=str(len(cases)))
    counts = Counter()
    for case, record in cases.items():
        phases = record["outcomes"]
        outcome = "passed"
        if "failed" in phases.values():
            outcome = "failure"
        elif not complete(phases):
            outcome = "error"
        elif "skipped" in phases.values():
            outcome = "skipped"
        record["result"] = outcome
        counts[outcome] += 1
        group, method = case.split(" ", 1)[0].rsplit("::", 1)
        entry = elements.SubElement(
            suite, "testcase", classname=group, name=method + record["suffix"],
            time=f'{sum(record["seconds"].values()):.6f}',
        )
        if outcome != "passed":
            detail = record.get("skip_reason") or ("Incomplete execution" if outcome == "error"
                                                  else "See the corresponding workflow step")
            elements.SubElement(entry, outcome, message=detail)
    suite.set("failures", str(counts["failure"]))
    suite.set("skipped", str(counts["skipped"]))
    suite.set("errors", str(counts["error"]))
    elements.ElementTree(suite).write(directory / "results.xml", encoding="utf-8", xml_declaration=True)
    summary = {"exit_status": int(exit_status), "counts": dict(counts), "cases": list(cases.values())}
    (directory / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")


def verify_results(directory, mode):
    summary = json.loads((directory / "results.json").read_text(encoding="utf-8"))
    counts = summary["counts"]
    if not (directory / "results.xml").is_file():
        raise RuntimeError("Missing structured test report.")
    if Counter(case["result"] for case in summary["cases"]) != counts:
        raise RuntimeError("Inconsistent test totals.")
    if summary["exit_status"] or counts.get("failure") or counts.get("error") or not counts.get("passed"):
        raise RuntimeError("Missing or incomplete test execution.")
    if mode == "local" and counts.get("skipped"):
        raise RuntimeError("Local validation skipped required cases.")
    if mode == "container":
        for record in summary["cases"]:
            for phase, outcome in record["outcomes"].items():
                if outcome == "skipped" and not allowed_skip(
                    mode, record["name"], phase, record.get("skip_reason")
                ):
                    raise RuntimeError("Unexpected container skip.")

"""Summarize sanitized runner artifacts without importing the service or test suite."""

import argparse
import json
import math
import statistics
from collections import defaultdict
from pathlib import Path


def summarize(directory):
    grouped = defaultdict(list)
    for path in sorted(directory.rglob("stages.json")):
        stages = json.loads(path.read_text(encoding="utf-8"))
        group = (stages["mode"], stages["scope"], stages["database"], stages["runner"],
                 stages["architecture"], stages["python"], stages["maintenance_requested"])
        grouped[group].append((path.parent, stages))
    if not grouped:
        raise SystemExit("No stage reports found.")

    for group, records in grouped.items():
        mode, scope, database, platform, architecture, python, maintenance = group
        print(f"### {mode} · {scope} · {database} DB · {platform} {architecture} · Python {python}")
        print("Includes offline maintenance." if maintenance else "No offline maintenance requested.")
        durations = []
        for root, stages in records:
            outcome = "passed" if stages["successful"] else "failed"
            print(f"\n**{root.name}** {outcome} in {stages['total_seconds']:.2f} seconds  ")
            if stages["failed_stages"]:
                print("Failed stages — " + ", ".join(stages["failed_stages"]))
            print(" | ".join(f"{name} {seconds:.2f}s" for name, seconds in stages["seconds"].items()))
            result = root / "results.json"
            if not result.exists():
                if stages["successful"]:
                    raise SystemExit("Successful run lacks test results.")
                print("\nNo case results were produced.")
                continue
            report = json.loads(result.read_text(encoding="utf-8"))
            print("\n" + " · ".join(f"{count} {name}" for name, count in report["counts"].items()))
            if stages["successful"]:
                durations.append(stages["total_seconds"])
            print("\n| Slowest cases | Setup | Call | Teardown |")
            print("|---|---:|---:|---:|")
            ordered = sorted(report["cases"], key=lambda case: sum(case["seconds"].values()), reverse=True)
            for case in ordered[:5]:
                times = " | ".join(f"{case['seconds'].get(phase, 0):.3f}s" for phase in ("setup", "call", "teardown"))
                print(f"| {case['name']}{case['suffix']} | {times} |")
            print()
        if len(durations) >= 5:
            print(f"Median of {len(durations)} successful runner invocations — {statistics.median(durations):.2f}s")
        if len(durations) >= 20:
            percentile = sorted(durations)[math.ceil(len(durations) * 0.95) - 1]
            print(f"95th percentile — {percentile:.2f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    summarize(parser.parse_args().directory)

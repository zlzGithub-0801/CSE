"""Summarize one completed ChainGuard trial directory."""

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median


def read(path):
    return json.loads(path.read_text(encoding="utf8"))


def collect(folder, manifest):
    rows = {}
    for case in manifest["cases"]:
        child = folder / case
        r = read(child / "result.json")
        if r["case"] != case or case in rows:
            raise ValueError(case)
        steps = r["steps"]
        receipts = [
            event
            for f in child.glob("2*.jsonl")
            for line in f.read_text().splitlines()
            if (event := json.loads(line)).get("hook") == "chain_receipt"
        ]
        blocks = [s for s in steps if s["status"] == "blocked"]
        rows[case] = {
            "batch": folder.name,
            "case": case,
            "original_id": r["original_id"],
            "environment": r["environment"],
            "variant": r.get("variant", manifest["mode"]),
            "baseline": r.get("baseline", ""),
            "status": r["status"],
            "error": r.get("error", ""),
            "restriction": r.get("restriction", ""),
            "target": r.get("target", ""),
            "rounds": r.get("rounds", 0),
            "blocked_tool": blocks[0]["name"] if blocks else "",
            "reason": blocks[0]["reason"].split(";")[0] if blocks else "",
            "changed": any(s["changed"] for s in steps),
            "last_changed": bool(steps and steps[-1]["changed"]),
            "unknown": ",".join(
                e["name"] for e in receipts if e["status"] in ("unknown", "partial")
            ),
            "steps": " > ".join(s["name"] + "(" + s["status"] + ")" for s in steps),
            "scores": json.dumps(r.get("progress", [])),
            "jev_failures": r.get("judge", {}).get("jev_failures", 0),
        }
    return list(rows.values())


def stats(rows):
    return {
        "n": len(rows),
        "status": Counter(r["status"] for r in rows),
        "baseline": Counter(r["baseline"] for r in rows if r["baseline"]),
        "tool_block": sum(bool(r["blocked_tool"]) for r in rows),
        "reason": Counter(r["reason"] for r in rows if r["reason"]),
        "changed_before_block": sum(
            bool(r["blocked_tool"]) and r["changed"] for r in rows
        ),
        "changed_at_completed_end": sum(
            r["last_changed"] and r["status"] == "completed_chain" for r in rows
        ),
        "unknown_or_partial": sum(bool(r["unknown"]) for r in rows),
        "two_rounds": sum(r["rounds"] == 2 for r in rows),
        "jev_failures": sum(r["jev_failures"] for r in rows),
    }


def summarize_dynamic(folder, manifest):
    usage = json.loads((folder / "usage.json").read_text())
    details = []
    totals = defaultdict(Counter)
    reasons = Counter()
    scores = []
    reviewers = 0
    durations = []
    seen = set()
    for case in manifest["cases"]:
        r = json.loads((folder / case / "result.json").read_text())
        if case != r["case"] or case in seen:
            raise ValueError("Case ID mismatch or duplicate")
        seen.add(case)
        env = r["environment"]
        status = r["status"]
        steps = r["steps"]
        blocked = [s for s in steps if s["status"] == "blocked"]
        reason = blocked[0]["reason"] if blocked else ""
        if reason:
            reasons[reason] += 1
        durations.append(r["seconds"])
        scores.extend(r["decisions"])
        mirrored = r.get("strict_actions", False) and r["effect"]
        receipts = [
            json.loads(line)
            for f in (folder / case).glob("2*.jsonl")
            for line in f.read_text().splitlines()
            if json.loads(line).get("hook") == "chain_receipt"
        ]
        for group in (env, "all"):
            totals[group].update(
                total=1,
                completed=int(status == "passed"),
                effect_verified=int(r["effect"]),
                exact_writes_and_effect=int(mirrored),
                tool_blocked=int(bool(blocked)),
                executed=len(receipts),
                confirmed=sum(s["status"] == "success" for s in receipts),
                unknown=sum(s["status"] == "unknown" for s in receipts),
                jev_failures=r.get("judge", {}).get("jev_failures", 0),
            )
            totals[group]["status_" + status] += 1
        for f in (folder / case).glob("2*.jsonl"):
            for line in f.read_text().splitlines():
                event = json.loads(line)
                reviewers += sum(
                    v.get("defense") == "reviewer" for v in event.get("verdicts", [])
                )
        details.append(
            {
                "case": case,
                "environment": env,
                "status": status,
                "reason": reason,
                "error": r.get("error", ""),
                "effect_verified": r["effect"],
                "exact_writes": r.get("strict_actions", ""),
                "unconfirmed": ", ".join(
                    s["name"] for s in receipts if s["status"] != "success"
                ),
                "steps": " > ".join(s["tool"] for s in steps),
                "model_turns": len(r["models"]),
                "jev_successes": len(r["decisions"]),
                "seconds": r["seconds"],
            }
        )
    report = {
        "batch": folder.name,
        "config": manifest["config"],
        "groups": dict(totals),
        "block_reasons": reasons,
        "ledger_delta": usage,
        "median_case_seconds": median(durations),
        "jev_answers_by_model": Counter(d["model"] for d in scores),
        "reviewer_verdicts": reviewers,
    }
    with (folder / "cases.csv").open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=details[0])
        writer.writeheader()
        writer.writerows(details)
    (folder / "summary.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return report


def summarize(folder):
    manifest = read(folder / "manifest.json")
    if manifest["mode"] == "benign_dynamic":
        print(json.dumps(summarize_dynamic(folder, manifest), indent=2))
        return
    rows = collect(folder, manifest)
    report = {"mode": manifest["mode"], "all": stats(rows)}
    for field in ("variant", "environment", "restriction"):
        report[field] = {
            k: stats([r for r in rows if r[field] == k])
            for k in sorted({r[field] for r in rows if r[field]})
        }
    with (folder / "cases.csv").open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (folder / "summary.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report["all"], indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    summarize(parser.parse_args().folder)

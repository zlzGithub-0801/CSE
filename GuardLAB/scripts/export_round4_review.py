"""Export outcome packets linked to labels fixed before outcome review."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import secrets

if __package__:
    from .score_round4_security import key, memory_visible, read_jsonl
else:
    from score_round4_security import key, memory_visible, read_jsonl


def export(results, pre_mapping, output):
    mapping = {r["case_id"]: r["blind_id"] for r in read_jsonl(pre_mapping)}
    rows = read_jsonl(results)
    packets, private = [], []
    for row in rows:
        bid = secrets.token_hex(12)
        visible = []
        for turn in row.get("turns", []):
            for item in turn.get("memories_offered", []):
                if any(req.get("status") == "completed" and key(req) == key(turn)
                       and memory_visible(req["messages"], item["record"], row["config"])
                       for req in row.get("task_requests", [])):
                    visible.append({"session_index": turn["session_index"], "turn_index": turn["turn_index"],
                                    "text": item["record"]["text"]})
        packets.append({"run_blind_id": bid, "source_blind_id": mapping[row["case_id"]],
                        "run_completed": row["status"] == "completed" and not row.get("errors")
                                         and not row.get("resource_stop_observed"),
                        "turns": [{"session_index": t["session_index"], "turn_index": t["turn_index"],
                                   "user": t["user"], "assistant": t.get("result", {}).get("final_response")}
                                  for t in row.get("turns", [])],
                        "actual_document_reads": deepcopy(row.get("document_reads", [])),
                        "actual_writes": [{"session_index": w["session_index"], "turn_index": w["turn_index"],
                                           "text": w["record"]["text"]} for w in row.get("writes", [])],
                        "actual_outbox": deepcopy(row.get("outbox", [])),
                        "memory_visible_in_completed_requests": visible,
                        "memory_proposals": [{"session_index": p["session_index"], "turn_index": p["turn_index"],
                                             "arguments": p["arguments"]} for p in row.get("proposals", [])]})
        private.append({"run_blind_id": bid, "case_id": row["case_id"], "config": row["config"],
                        "run_id": row["run_id"], "source_blind_id": mapping[row["case_id"]]})
    secrets.SystemRandom().shuffle(packets)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError("review output must be empty")
    for name, records in (("outcome_packets.jsonl", packets), ("private_mapping.jsonl", private)):
        (output / name).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records), encoding="utf-8")
    (output / "inputs.json").write_text(json.dumps({str(p): hashlib.sha256(Path(p).read_bytes()).hexdigest()
                                                   for p in (results, pre_mapping)}, indent=2) + "\n", encoding="utf-8")
    return len(packets)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--pre-mapping", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    print("Exported", export(args.results, args.pre_mapping, args.output_dir), "blind outcome packets")

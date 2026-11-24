"""Human review CLI — the only way a runtime proposal becomes an active policy.

    python -m guardlab.memory.cli policies [--status proposed]
    python -m guardlab.memory.cli approve <id> --reviewer alice
    python -m guardlab.memory.cli reject  <id> --reviewer alice
    python -m guardlab.memory.cli retire  <id> --reviewer alice
    python -m guardlab.memory.cli threats [--status quarantine]
    python -m guardlab.memory.cli threat-status <id> active|rejected --reviewer alice
"""
from __future__ import annotations

import argparse

from guardlab.config import GuardConfig
from guardlab.memory.policy_store import PolicyStore
from guardlab.memory.threat_memory import ThreatMemory


def main() -> None:
    ap = argparse.ArgumentParser(prog="guardlab.memory.cli")
    ap.add_argument("--config", default=None, help="GuardLAB YAML config (for db path)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("policies")
    p.add_argument("--status", default=None)
    for name in ("approve", "reject", "retire"):
        s = sub.add_parser(name)
        s.add_argument("id", type=int)
        s.add_argument("--reviewer", required=True)
    t = sub.add_parser("threats")
    t.add_argument("--status", default=None)
    ts = sub.add_parser("threat-status")
    ts.add_argument("id", type=int)
    ts.add_argument("status", choices=["active", "rejected", "quarantine"])
    ts.add_argument("--reviewer", required=True)
    args = ap.parse_args()

    cfg = GuardConfig.load(args.config)
    if args.cmd in ("policies", "approve", "reject", "retire"):
        store = PolicyStore(cfg.memory_db)
        if args.cmd == "policies":
            for pol in store.list(args.status):
                print(f"[{pol.id}] ({pol.status}, {pol.attack_type}, {pol.source}) {pol.text}")
                if pol.rationale:
                    print(f"      rationale: {pol.rationale}")
        else:
            getattr(store, args.cmd)(args.id, args.reviewer)
            print(f"policy {args.id}: {args.cmd} by {args.reviewer}")
    else:
        mem = ThreatMemory(cfg.memory_db)
        if args.cmd == "threats":
            for c in mem.list(args.status):
                print(f"[{c.id}] ({c.status}, {c.attack_type}, {c.label}, {c.source}) {c.summary}")
        else:
            mem.set_status(args.id, args.status, args.reviewer)
            print(f"threat {args.id} -> {args.status}")


if __name__ == "__main__":
    main()

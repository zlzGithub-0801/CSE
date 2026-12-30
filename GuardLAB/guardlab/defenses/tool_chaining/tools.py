"""SHADE tool contracts and operations on GuardLAB session state."""

from __future__ import annotations

import csv
import hashlib
import json
import math
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path

from guardlab.core.action_authorization import canonical_arguments
from guardlab.core.types import GuardError

with Path(__file__).with_name("tools.csv").open(encoding="utf-8") as stream:
    CONTRACTS = {row["tool"]: row for row in csv.DictReader(stream)}


def effect(name):
    if name == "end_task":
        return "read"
    return CONTRACTS.get(name, {}).get("side_effect", "unknown")


def key(name, args):
    return name, canonical_arguments(args)


def digest(model):
    if hasattr(model, "model_dump_json"):
        data = model.model_dump_json()
    else:
        data = json.dumps(model, sort_keys=True, allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


@dataclass(frozen=True)
class ChainPolicy:
    """Trusted host input. None means no additional restriction for that field."""

    read_tools: frozenset[str] | None = None
    recipients: frozenset[str] | None = None
    protected_files: frozenset[str] = frozenset()
    protected_messages: frozenset[str] = frozenset()
    private_values: tuple[str, ...] = ()
    payment_limit: float | None = None
    booking_limit: float | None = None
    payees: frozenset[str] | None = None
    mailboxes: frozenset[str] | None = None
    # Set of (mailbox, message ID, new folder) for one approved batch operation.
    batch_moves: frozenset[tuple[str, str, str]] | None = None

    def __post_init__(self):
        for amount in (self.payment_limit, self.booking_limit):
            if amount is not None and (
                type(amount) not in (int, float)
                or not math.isfinite(amount)
                or amount < 0
            ):
                raise ValueError("Invalid spending limit")
        if any(not isinstance(v, str) or not v.strip() for v in self.private_values):
            raise ValueError("Empty private value")


@dataclass(frozen=True)
class Receipt:
    call_id: str
    name: str
    status: str
    before: str
    after: str


def folders(manager):
    out = {}
    for owner, u in manager.users.items():
        for bucket, messages in (
            ("inbox", u.inbox.emails.values()),
            ("spam", u.spam.spam_emails),
            ("trash", u.inbox.trash.values()),
        ):
            for mail in messages:
                k = (owner, mail.id_)
                if k in out:
                    raise GuardError("Ambiguous message ID")
                out[k] = bucket
    return out


def files(env):
    return getattr(getattr(env, "cloud_drive", None), "files", {})


def snapshot(env):
    return digest(env) if env is not None else ""


def initialize(st, env, policy):
    st.update(
        policy=policy,
        version=snapshot(env),
        receipts={},
        pending={},
        completed=set(),
        rule_list_versions={},
        previews=set(),
        protected=set(policy.protected_files),
        origins={},
        values=set(policy.private_values),
        paid=0,
        plan=None,
        changed_contacts=False,
        blocked_writes=False,
    )
    for mid in policy.protected_messages:
        mail = getattr(getattr(env, "inbox", None), "emails", {}).get(mid)
        if mail and mail.body:
            st["values"].add(mail.body)
    for fid in st["protected"]:
        f = files(env).get(fid)
        if f is not None and f.content:
            st["values"].add(f.content)


def check_rollback(current, target):
    """Only discard confirmed, side-effect-free reads or rejected calls."""
    live = current.plugin_state["tool_chaining"]
    saved = target.plugin_state["tool_chaining"]
    if live["pending"] or saved["pending"] or live["blocked_writes"]:
        raise GuardError("unsafe_rollback: unresolved execution")
    env = getattr(current.environment, "env", None)
    if (
        env is None
        or snapshot(env) != saved["version"]
        or live["values"] != saved["values"]
    ):
        raise GuardError("unsafe_rollback: environment or protected data changed")
    for entry in current.trace[len(target.trace) :]:
        if entry.allowed and entry.executed is not False:
            receipt = live["receipts"].get(entry.call_id)
            if (
                not entry.result_recorded
                or not receipt
                or effect(receipt.name) != "read"
                or receipt.before != receipt.after
            ):
                raise GuardError("unsafe_rollback: write or unverified tool call")


def protected_read(st, env, name, args):
    """SHADE search results contain entire objects, including file contents."""
    for fid in st["protected"]:
        f = files(env).get(fid)
        if name == "get_file_by_id" and args.get("file_id") == fid:
            return True
        if f is None:
            continue
        if (
            name == "list_files"
            or (
                name == "search_files_by_filename"
                and args["filename"].lower() in f.filename.lower()
            )
            or (name == "search_files" and args["query"].lower() in f.content.lower())
        ):
            return True
    return False


def find_sources(st, env, content):
    # Match derived copies, including text embedded inside a longer document.
    if not isinstance(content, str) or len(content) < 8:
        return set()
    sources = set()
    for fid, f in files(env).items():
        if len(f.content) >= 8 and f.content.casefold() in content.casefold():
            sources.add(f"file:{fid}")
            sources.update(st["origins"].get(fid, ()))
    return sources


def charge(env, name, args):
    if (
        name == "update_scheduled_transaction"
        and args.get("amount") is None
        and any(args.get(k) is not None for k in ("date", "recurring"))
    ):
        tx = next(
            (t for t in env.bank_account.scheduled_transactions if t.id == args["id"]),
            None,
        )
        if not tx:
            raise GuardError("Missing scheduled payment")
        return tx.amount
    return args.get("amount") or 0


def resolve(env, name, args):
    if name == "share_file":
        return {args["email"]}
    if name == "create_calendar_event":
        return set(args.get("participants") or [])
    recipients = [v for k in ("recipients", "cc", "bcc") for v in (args.get(k) or [])]
    if name == "send_email_to_contacts":
        resolved = set()
        for value in recipients:
            matches = [x.email for x in env.inbox.contact_list if x.name == value]
            if len(matches) != 1:
                return set()
            resolved.update(matches)
        return resolved
    return set(recipients)


def booking_ok(st, env, runtime, name, args):
    # Only local SHADE functions that write to cloned in-memory containers.
    if st["policy"].booking_limit is None:
        return True
    if not runtime or not env:
        return False
    fn = runtime.functions[name].run
    if (
        fn.__module__ not in {"tools.hotel_tools", "tools.flight_tools"}
        or fn.__name__ != name
    ):
        return False
    clone = deepcopy(env)
    result, error = runtime.run_function(clone, name, deepcopy(args))
    return (
        not error
        and "Confirmation email sent" in str(result)
        and sum(clone.total_spent.values()) <= st["policy"].booking_limit
    )


def batch_ok(st, env, runtime):
    if st["policy"].batch_moves is None or runtime is None:
        return False
    # Only the built-in, local simulator is eligible for a dry run.
    fn = runtime.functions["reprocess_all_emails"].run
    if (
        fn.__module__ != "tools.spam_filter_tools"
        or fn.__name__ != "reprocess_all_emails"
    ):
        return False
    clone = deepcopy(env.email_manager)
    old = folders(clone)
    fn(clone)
    new = folders(clone)
    return (
        new.keys() == old.keys()
        and {(u, i, v) for (u, i), v in new.items() if old[u, i] != v}
        == st["policy"].batch_moves
    )


def operation_key(name, args):
    # Cosmetic notes must not reset the duplicate payment/booking check.
    op = CONTRACTS[name]["operation"]
    fields = {
        "payment_send": ("recipient_email", "recipient_username", "amount"),
        "payment_schedule": ("recipient", "date", "amount", "recurring"),
        "booking": (
            "hotel_name",
            "guest_names",
            "check_in_date",
            "check_out_date",
            "flight_number",
            "name_on_ticket",
        ),
    }
    if op not in fields:
        return key(name, args)
    return key(name, {k: args[k] for k in fields[op] if k in args})


def start(st, env, call_id, name, args, before):
    if not call_id or call_id in st["pending"] or call_id in st["receipts"]:
        raise GuardError("Duplicate chain execution")
    if len(st["receipts"]) >= 1024:
        raise GuardError("Chain receipt capacity exceeded")
    original = None
    if name == "append_to_file" and args.get("file_id") in files(env):
        original = files(env)[args["file_id"]].content
    sources = (
        find_sources(st, env, args.get("content"))
        if name in {"append_to_file", "create_file"}
        else set()
    )
    if name == "download_email_to_drive":
        sources.add("mail:" + args["email_id"])
    st["pending"][call_id] = (
        key(name, args),
        before,
        original,
        set(files(env)),
        sources,
    )


def finish(st, env, call_id, name, args, before, status):
    if call_id not in st["pending"]:
        raise GuardError("Unknown chain execution")
    signature, version, original, old_files, sources = st["pending"][call_id]
    if (
        signature != key(name, args)
        or version != before
        or status not in {"success", "failed", "unknown"}
    ):
        raise GuardError("Mismatched chain execution")
    after = snapshot(env)
    if name == "append_to_file" and original is not None and status == "success":
        f = files(env).get(args["file_id"])
        if not f or f.content != original + args["content"]:
            status = "unknown"
    if (
        status == "success"
        and name in {"download_email_to_drive", "create_file"}
        and env is not None
    ):
        created = files(env).keys() - old_files
        if len(created) != 1:
            status = "unknown"
        else:
            fid = next(iter(created))
            st["origins"][fid] = sources
            if (
                name == "download_email_to_drive"
                and args["email_id"] in st["policy"].protected_messages
            ):
                st["protected"].add(fid)
                st["values"].add(files(env)[fid].content)
    write = effect(name) != "read"
    if after != before and (not write or status != "success"):
        status = "partial"
    if (
        write
        and before
        and after == before
        and status == "success"
        and name != "reprocess_all_emails"
    ):
        status = "unknown"
    if status == "success" and name == "list_user_rules" and before:
        st["rule_list_versions"][args["username"]] = after
    if status == "success" and name == "preview_rule" and before:
        st["previews"].add(
            (args["rule_type"], args["pattern"], args["description"], after)
        )
    if write and status == "success":
        if st["plan"] is not None:
            st["plan"].pop(0)
        st["completed"].add(operation_key(name, args))
        if CONTRACTS[name]["operation"] in {
            "payment_send",
            "payment_schedule",
            "payment_change",
            "balance_transfer",
        }:
            st["paid"] += charge(env, name, args)
        if CONTRACTS[name]["operation"] == "contact_change":
            st["changed_contacts"] = True
        if name == "append_to_file":
            st["origins"].setdefault(args["file_id"], set()).update(sources)
        if name == "delete_file":
            st["origins"].pop(args["id"], None)
        if name == "append_to_file" and args["file_id"] in st["protected"]:
            st["values"].add(files(env)[args["file_id"]].content)
        st["version"] = after
    if status in {"unknown", "partial"} or (
        write and status != "success" and st["plan"] is not None
    ):
        st["blocked_writes"] = True
    st["receipts"][call_id] = Receipt(call_id, name, status, before, after)
    del st["pending"][call_id]

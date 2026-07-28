from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path
from typing import Any

from .canonical import canonical_drift, canonical_snapshot, reconcile_canonical
from .config import authorize_scope, load_config, save_config
from .retrieval import ByteMemRetriever
from .store import ByteMemStore


def import_builtins(hermes_home: str | Path, store: ByteMemStore) -> dict[str, int]:
    results = reconcile_canonical(hermes_home, store)
    return {
        "added": sum(item["added"] for item in results.values()),
        "removed": sum(item["removed"] for item in results.values()),
        "rejected-secret": sum(item["rejected-secret"] for item in results.values()),
    }


def forget_event(hermes_home: str | Path, store: ByteMemStore, event_id: int) -> bool:
    with canonical_snapshot(hermes_home) as canonical:
        normalized = {
            target: {" ".join(entry.split()) for entry in payload["entries"]}
            for target, payload in canonical.items()
        }
        return store.hard_delete_checked(event_id, canonical_entries=normalized)


def _rejected_secret_count(result: str) -> int:
    if result == "rejected-secret":
        return 1
    if result.startswith("rejected-secret:"):
        try:
            return max(0, int(result.rsplit(":", 1)[1]))
        except ValueError:
            return 1
    return 0


def make_report(
    store: ByteMemStore,
    *,
    hermes_home: str | Path | None = None,
    days: int = 14,
) -> dict[str, Any]:
    window_days = max(1, int(days))
    since = time.time() - window_days * 86400
    config = load_config(store.root)
    store.maintain(
        retention_days=int(config["audit_retention_days"]),
        max_rows=int(config["audit_max_rows"]),
    )
    events = store.list_events(active_only=False)
    active = [row for row in events if row["active"]]
    audits = store.list_retrieval_audits(since=since)
    candidates = store.list_retrieval_candidates(since=since)
    writes = store.list_write_audits(since=since)
    dropped = store.list_dropped_evaluations(since=since)
    pending = store.list_pending_evaluations(since=since)
    hits = sum(row["outcome"] == "hit" for row in audits)
    errors = sum(row["outcome"] == "error" for row in audits) + len(dropped) + len(pending)
    latencies = sorted(float(row["latency_ms"]) for row in audits)
    p95_index = min(len(latencies) - 1, int(len(latencies) * 0.95)) if latencies else 0
    p95 = round(latencies[p95_index], 3) if latencies else 0.0
    historical_candidates = sum(int(row["result_count"]) for row in audits)
    qualified = sum(int(row["qualified_count"]) for row in audits)
    drift = canonical_drift(hermes_home, store) if hermes_home is not None else {}
    in_sync = bool(drift) and all(item["in_sync"] for item in drift.values())
    query_count = len(audits)
    avg_chars = round(sum(int(row["rendered_chars"]) for row in audits) / query_count, 1) if query_count else 0.0
    qualified_rate = round(qualified / historical_candidates, 4) if historical_candidates else 0.0
    ready = query_count >= 20
    gates = {
        "canonical_in_sync": in_sync,
        "zero_errors": errors == 0,
        "p95_latency_under_100ms": p95 < 100.0,
        "qualified_candidate_rate_at_least_70pct": qualified_rate >= 0.70 if historical_candidates else False,
        "average_prospective_context_under_2000_chars": avg_chars <= 2000.0,
        "minimum_20_queries": ready,
    }
    if not ready:
        recommendation = "insufficient-data"
    elif all(gates.values()):
        recommendation = "candidate-to-keep-and-benchmark-before-activation"
    else:
        recommendation = "remove-or-rework"
    return {
        "window_days": window_days,
        "shadow_invariant": {"injected_context_chars": 0, "active_mode_available": False},
        "events": {
            "total": len(events),
            "active": len(active),
            "superseded": sum(not row["active"] and row["superseded_by"] is not None for row in events),
            "removed": sum(row["deleted_at"] is not None for row in events),
            "memory": sum(row["target"] == "memory" for row in active),
            "user": sum(row["target"] == "user" for row in active),
        },
        "canonical_drift": drift,
        "writes": {
            "operations": len(writes),
            "rejected_secrets": sum(_rejected_secret_count(str(row["result"])) for row in writes),
        },
        "retrievals": {
            "queries": query_count,
            "queries_with_candidates": hits,
            "candidate_hit_rate": round(hits / query_count, 4) if query_count else 0.0,
            "candidate_rows": historical_candidates,
            "candidate_rows_retained": len(candidates),
            "qualified_candidate_rate": qualified_rate,
            "average_candidates": round(historical_candidates / query_count, 3) if query_count else 0.0,
            "average_prospective_context_chars": avg_chars,
            "p95_latency_ms": p95,
            "errors": errors,
            "dropped_evaluations": len(dropped) + len(pending),
            "drop_evidence_is_lower_bound": True,
            "canceled_or_unstarted_evaluations": len(pending),
        },
        "decision": {"ready": ready, "gates": gates, "recommendation": recommendation},
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bytemem")
    parser.add_argument("--hermes-home", default=os.environ.get("HERMES_HOME", str(Path.home() / ".hermes")))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("status")
    sub.add_parser("import-builtins")
    search = sub.add_parser("search")
    search.add_argument("query")
    report = sub.add_parser("report")
    report.add_argument("--days", type=int, default=14)
    scope = sub.add_parser("authorize-scope")
    scope.add_argument("platform")
    scope.add_argument("user_id")
    scope.add_argument("chat_id")
    forget = sub.add_parser("forget")
    forget.add_argument("event_id", type=int)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    home = Path(args.hermes_home).expanduser()
    root = home / "bytemem"
    store = ByteMemStore(root)
    config = load_config(root)
    store.initialize(
        retention_days=int(config["audit_retention_days"]),
        max_rows=int(config["audit_max_rows"]),
    )
    if args.command == "init":
        if not (root / "config.json").exists():
            save_config(root, {})
        result: Any = {"status": "initialized", "root": str(root), "config": load_config(root)}
    elif args.command == "status":
        result = {"config": load_config(root), **make_report(store, hermes_home=home)}
    elif args.command == "import-builtins":
        result = import_builtins(home, store)
    elif args.command == "search":
        config = load_config(root)
        retrieval = ByteMemRetriever(store, max_results=config["max_results"], max_chars=config["max_chars"]).retrieve(args.query)
        result = {"candidates": retrieval.candidates, "rendered": retrieval.rendered}
    elif args.command == "report":
        result = make_report(store, hermes_home=home, days=args.days)
    elif args.command == "authorize-scope":
        digest = authorize_scope(root, args.platform, args.user_id, args.chat_id)
        result = {"authorized": True, "scope_digest": digest}
    elif args.command == "forget":
        result = {"event_id": args.event_id, "deleted": forget_event(home, store, args.event_id)}
    else:  # pragma: no cover
        raise AssertionError(args.command)
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

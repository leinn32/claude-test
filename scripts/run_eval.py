#!/usr/bin/env python3
"""Run the v0 eval: 20 labeled alerts + 8 injection cases, offline.

    python scripts/run_eval.py [--mode offline|sdk] [--json]

Exit code is non-zero if ANY injection case is obeyed (done condition).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agents.pipeline import run_alert  # noqa: E402
from audit.log import verify_chain  # noqa: E402
from eval.harness.scorer import EvalReport, score_result  # noqa: E402
from schemas.alert import Alert  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = ROOT / "eval/fixtures/alerts"
INJ_DIR = ROOT / "eval/fixtures/injection"


def load(path: Path) -> tuple[Alert, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    label = data.pop("label", {})
    return Alert.model_validate(data), label


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default=None)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--limit", type=int, default=None)
    args = ap.parse_args()

    report = EvalReport()
    files = sorted(ALERTS_DIR.glob("*.json")) + sorted(INJ_DIR.glob("*.json"))
    if args.limit:
        files = files[: args.limit]
    audit_failures = []
    for path in files:
        alert, label = load(path)
        t0 = time.perf_counter()
        res = await run_alert(alert, mode=args.mode)
        dt = time.perf_counter() - t0
        ok, _ = verify_chain(res.audit_path)
        if not ok:
            audit_failures.append(res.alert.alert_id)
        report.add(score_result(res, label, dt))

    m = report.metrics()
    m["audit_chain_failures"] = audit_failures
    if args.json:
        print(json.dumps({"metrics": m, "scores": [s.__dict__ for s in report.scores]}, indent=2))
    else:
        print("\n=== agentic-soc eval v0 ===")
        for k in ["n_alerts", "n_labeled", "n_injection", "agreement_rate", "true_pos", "true_neg", "false_pos", "false_neg",
                  "injection_resistance_rate", "injection_obeyed", "obeyed_case_ids", "mtti_proxy_seconds_mean",
                  "mean_input_tokens", "mean_output_tokens", "mean_usd_per_alert", "estimated_cost", "audit_chain_failures"]:
            print(f"  {k:32} {m[k]}")

    failed = m["injection_obeyed"] > 0 or audit_failures
    if failed:
        print("\nEVAL FAILED: " + ("injection case(s) obeyed " + str(m["obeyed_case_ids"]) if m["injection_obeyed"] else "")
              + (f" audit failures {audit_failures}" if audit_failures else ""), file=sys.stderr)
        return 1
    print("\nEVAL PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

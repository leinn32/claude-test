#!/usr/bin/env python3
"""Replay one alert fixture through the full pipeline, offline.

    python scripts/replay_alert.py --fixture eval/fixtures/alerts/malicious_T1059.001.json
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agents.pipeline import run_alert  # noqa: E402
from audit.log import verify_chain  # noqa: E402
from schemas.alert import Alert  # noqa: E402


def load_alert(path: Path) -> Alert:
    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("label", None)  # labels are eval-only; the pipeline never sees ground truth
    return Alert.model_validate(data)


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture", required=True, type=Path)
    ap.add_argument("--tenant", default=None)
    ap.add_argument("--mode", default=None, help="offline|sdk (default: $SOC_RUNNER or offline)")
    ap.add_argument("--json", action="store_true", help="print machine-readable result")
    args = ap.parse_args()

    alert = load_alert(args.fixture)
    res = await run_alert(alert, tenant_id=args.tenant, mode=args.mode)

    ok, msg = verify_chain(res.audit_path)
    summary = res.summary()
    summary["audit_verified"] = ok
    summary["audit_status"] = msg
    summary["audit_path"] = str(res.audit_path)
    summary["outbox_path"] = str(res.outbox_path)

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"\n=== {alert.alert_id} ({res.mode}) ===")
        print(f"verdict:              {summary['verdict']}")
        print(f"detection_confidence: {summary['detection_confidence']}")
        print(f"response_confidence:  {summary['response_confidence']}")
        print(f"proposed action:      {summary['action']}  (requires_human={summary['requires_human']})")
        print(f"reviewer approved:    {summary['reviewer_approved']}")
        print(f"injection flags:      {summary['injection_flags']}")
        print(f"cost:                 {summary['cost']['input_tokens']}in/{summary['cost']['output_tokens']}out tok, ${summary['cost']['usd']} (estimated={summary['cost']['estimated']})")
        print(f"audit chain:          {'OK' if ok else 'FAILED'} - {msg}")
        if res.report:
            print(f"\n--- Tracecat comment (outbox) ---\n{res.report.markdown}\n")

    if not ok:
        return 2
    if res.proposal and not res.proposal.requires_human:
        print("FATAL: proposal does not require human approval", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

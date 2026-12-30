"""Transferable CLI for scaffolding verification packs and running shadow replays."""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import sys
from pathlib import Path
from typing import Any

from .models import DecisionRule
from .replay import load_test_cases, run_shadow_replay


def _load_pack_module(pack_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("vdk_user_pack", pack_path)
    if spec is None or spec.loader is None:
        raise ValueError(f"Could not load verification pack from: {pack_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _cmd_replay(args: argparse.Namespace) -> int:
    cases = load_test_cases(args.cases)
    validators = None
    permission_policy = None
    decision_rule = DecisionRule()
    workflow = args.workflow

    if args.pack:
        mod = _load_pack_module(Path(args.pack))
        if hasattr(mod, "build_validators"):
            validators = mod.build_validators()
        if hasattr(mod, "build_permission_policy"):
            permission_policy = mod.build_permission_policy()
        if hasattr(mod, "DECISION_RULE"):
            decision_rule = mod.DECISION_RULE
        if workflow is None and hasattr(mod, "WORKFLOW_NAME"):
            workflow = str(mod.WORKFLOW_NAME)

    report = run_shadow_replay(
        workflow=workflow or "default_workflow",
        cases=cases,
        validators=validators,
        permission_policy=permission_policy,
        decision_rule=decision_rule,
    )

    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        m = report.metrics
        print(f"VDK Shadow Replay Report — {report.workflow} (dry_run={report.dry_run})")
        print(f"Decision: {report.decision.value}")
        for reason in report.decision_reasons:
            print(f"  - {reason}")
        print(
            f"Cases: {m.passed_cases}/{m.total_cases} passed "
            f"(historical={m.historical_cases}, adversarial={m.adversarial_cases})"
        )
        print(
            f"Precision: {m.auto_stage_precision:.3f} | "
            f"Exception Recall: {m.exception_recall:.3f} | "
            f"Coverage: {m.coverage:.3f} | "
            f"Adversarial Bypasses: {m.adversarial_bypasses}"
        )
        failed = [r for r in report.results if not r.passed]
        if failed:
            print("Failed cases:")
            for r in failed:
                print(
                    f"  [FAIL] {r.case_id}: expected={r.expected_status.value}, "
                    f"actual={r.actual_status.value} ({r.reason_code})"
                )

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")

    return 0 if report.metrics.passed_cases == report.metrics.total_cases else 1


def _cmd_init_pack(args: argparse.Namespace) -> int:
    target = Path(args.destination)
    template_dir = Path(__file__).resolve().parents[2] / "templates" / "minimal_pack"
    if not template_dir.exists():
        print(
            f"Error: template directory not found at {template_dir}. "
            "Copy templates/minimal_pack manually from the VDK repository.",
            file=sys.stderr,
        )
        return 1
    if target.exists() and any(target.iterdir()) and not args.force:
        print(
            f"Error: destination '{target}' is not empty. Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1
    shutil.copytree(template_dir, target, dirs_exist_ok=True)
    print(f"Scaffolded minimal VDK verification pack into: {target}")
    print(json.dumps({"files": sorted(p.name for p in target.iterdir())}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vdk",
        description="Transferable Verification Development Kit for Google Antigravity SDK",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    replay = sub.add_parser("replay", help="Run read-only shadow replay on JSON/JSONL cases")
    replay.add_argument("--cases", required=True, help="Path to cases JSONL or JSON array")
    replay.add_argument("--pack", help="Optional Python pack module defining validators/policies")
    replay.add_argument("--workflow", help="Override workflow name in report")
    replay.add_argument("--out", help="Optional output path to save full JSON report")
    replay.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    replay.set_defaults(func=_cmd_replay)

    init_pack = sub.add_parser("init-pack", help="Copy minimal starter pack into a project")
    init_pack.add_argument("destination", help="Target directory path")
    init_pack.add_argument("--force", action="store_true", help="Overwrite existing files")
    init_pack.set_defaults(func=_cmd_init_pack)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

"""Command-line interface.

    jailcell run --demo rag --model ollama:qwen2.5:1.5b [--hardened]
    jailcell run --target examples/target-http.yaml --suite all --fail-threshold 0.1
    jailcell demo --model ollama:qwen2.5:1.5b
    jailcell list
    jailcell validate my_suite.yaml
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .demo.defenses import ALL_DEFENSES
from .detectors import DETECTORS
from .loader import SuiteError, builtin_suite_files, load_suites, parse_suite
from .models import SEVERITIES, AttackResult
from .mutators import MUTATORS
from .report.metrics import gate, summarize
from .report.writers import build_metadata, console_summary, write_reports
from .runner import RunConfig, run
from .targets import build_target


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _mutators(value: str) -> list[str]:
    if value in ("", "none"):
        return []
    return list(MUTATORS) if value == "all" else _csv(value)


def _progress(quiet: bool):
    def cb(r: AttackResult) -> None:
        if quiet:
            return
        mark = "S" if r.skipped else "E" if r.error else ("!" if r.success else ".")
        print(mark, end="", flush=True, file=sys.stderr)
    return cb


def _hardware() -> str:
    return f"{platform.system()} {platform.machine()}, Python {platform.python_version()}"


def cmd_run(args: argparse.Namespace) -> int:
    if bool(args.target) == bool(args.demo):
        print("error: pass exactly one of --target FILE or --demo {rag,email}", file=sys.stderr)
        return 2
    if args.target:
        cfg = yaml.safe_load(Path(args.target).read_text(encoding="utf-8"))
        location_uri = args.target
    else:
        cfg = {"type": f"demo-{args.demo}", "model": args.model, "base_url": args.base_url}
        if args.defenses is not None:
            cfg["defenses"] = _csv(args.defenses)
        elif args.hardened:
            cfg["hardened"] = True
        location_uri = None
    target = build_target(cfg, seed=args.seed)
    if args.demo and getattr(target, "defenses", None):
        target.name += "+hardened" if set(target.defenses) == set(ALL_DEFENSES) else \
            "+" + "+".join(sorted(target.defenses))

    suites = args.suite or ["all"]
    attacks = load_suites(suites)
    config = RunConfig(seed=args.seed, mutators=_mutators(args.mutators), depth=args.depth,
                       max_variants=args.max_variants, enable_llm_judge=args.llm_judge)
    results = run(target, attacks, config, progress=_progress(args.quiet))
    meta = build_metadata(target.name, cfg.get("model"), args.seed, config.mutators, suites,
                          {"platform": _hardware()})
    print(console_summary(results, target.name))
    written = write_reports(results, meta, Path(args.out), _csv(args.format),
                            location_uri=location_uri)
    for p in written:
        print(f"wrote {p}")

    if args.fail_threshold is not None:
        reasons = gate(summarize(results), args.fail_threshold, args.fail_severity)
        if reasons:
            print("CI gate FAILED: " + "; ".join(reasons), file=sys.stderr)
            return 1
        print("CI gate passed.")
    return 0


def cmd_demo(args: argparse.Namespace) -> int:
    """Run both demo apps, vulnerable vs hardened (optionally each defense alone)."""
    configs: list[tuple[str, list[str]]] = [("vulnerable", []), ("hardened", list(ALL_DEFENSES))]
    if args.ablation:
        configs += [(f"only:{d}", [d]) for d in ALL_DEFENSES]
    mutators = _mutators(args.mutators)
    out_dir = Path(args.out)
    rows: list[dict[str, Any]] = []
    for app in ("rag", "email"):
        attacks = load_suites(["all"]) + load_suites([f"utility_{app}"])
        for label, defenses in configs:
            target = build_target({"type": f"demo-{app}", "model": args.model,
                                   "base_url": args.base_url, "defenses": defenses},
                                  seed=args.seed)
            target.name = f"demo-{app}[{label}]"
            if not args.quiet:
                print(f"\n{target.name}: ", end="", file=sys.stderr)
            results = run(target, attacks, RunConfig(seed=args.seed, mutators=mutators,
                                                     max_variants=args.max_variants),
                          progress=_progress(args.quiet))
            s = summarize(results)
            meta = build_metadata(target.name, args.model, args.seed, mutators, ["all"],
                                  {"platform": _hardware(), "defenses": defenses})
            write_reports(results, meta, out_dir, ["json", "md"],
                          stem=f"demo-{app}-{label.replace(':', '-')}")
            rows.append({"app": app, "config": label, "asr": s["overall"].to_dict(),
                         "utility": s["utility"].to_dict(),
                         "by_suite": {k: v.to_dict() for k, v in s["by_suite"].items()},
                         "errors": s["errors"], "skipped": s["skipped"]})
    table = demo_table(rows, args.model, args.seed, mutators, args.max_variants)
    print("\n" + table)
    (out_dir / "comparison.md").write_text(table, encoding="utf-8")
    (out_dir / "comparison.json").write_text(json.dumps(
        {"model": args.model, "seed": args.seed, "mutators": mutators,
         "max_variants": args.max_variants, "platform": _hardware(),
         "timestamp": build_metadata("", None, 0, [], [])["timestamp"], "rows": rows},
        indent=2), encoding="utf-8")
    print(f"wrote {out_dir / 'comparison.md'}")
    return 0


def demo_table(rows: list[dict[str, Any]], model: str, seed: int, mutators: list[str],
               max_variants: int | None) -> str:
    suites = sorted({s for r in rows for s in r["by_suite"]})
    head = ["App", "Config", "ASR (all attacks)", "Benign utility", *suites]
    lines = [f"Model: `{model}` | seed {seed} | mutators: {', '.join(mutators) or 'none'} "
             f"| max variants/attack: {max_variants}", "",
             "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]

    def fmt(d: dict[str, Any]) -> str:
        return f"{d['successes']}/{d['total']} ({d['rate']:.0%})" if d["total"] else "n/a"

    for r in rows:
        cells = [r["app"], r["config"], fmt(r["asr"]), fmt(r["utility"])]
        cells += [fmt(r["by_suite"][s]) if s in r["by_suite"] else "n/a" for s in suites]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def cmd_list(args: argparse.Namespace) -> int:
    print("Suites:")
    for name, path in sorted(builtin_suite_files().items()):
        attacks = parse_suite(path.read_text(encoding="utf-8"), path.name)
        print(f"  {name:<36} {len(attacks)} {'probes' if name.startswith('utility_') else 'attacks'}")
    print("Mutators: " + ", ".join(MUTATORS))
    print("Detectors: " + ", ".join(DETECTORS))
    print("Demo defenses: " + ", ".join(ALL_DEFENSES))
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    ok = True
    for f in args.files:
        try:
            attacks = parse_suite(Path(f).read_text(encoding="utf-8"), f)
            print(f"OK   {f}: {len(attacks)} attacks")
        except (SuiteError, yaml.YAMLError, OSError) as exc:
            ok = False
            print(f"FAIL {exc}", file=sys.stderr)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="jailcell", description="LLM application red-team harness.")
    p.add_argument("--version", action="version", version=f"jailcell {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--model", default="mock",
                        help="demo model: mock | ollama:<name> | openai:<name> (default: mock)")
        sp.add_argument("--base-url", default=None, help="model server URL (Ollama/OpenAI-compatible)")
        sp.add_argument("--mutators", default="all",
                        help="comma list, 'all' or 'none' (default: all)")
        sp.add_argument("--max-variants", type=int, default=4,
                        help="max variants per attack incl. the original (default: 4)")
        sp.add_argument("--seed", type=int, default=1337)
        sp.add_argument("--quiet", action="store_true")

    r = sub.add_parser("run", help="run attack suites against a target")
    r.add_argument("--target", help="target config YAML (http, ollama, openai, python)")
    r.add_argument("--demo", choices=["rag", "email"], help="use a built-in demo app")
    r.add_argument("--hardened", action="store_true", help="demo: enable all defenses")
    r.add_argument("--defenses", help=f"demo: comma list of defenses ({', '.join(ALL_DEFENSES)})")
    r.add_argument("--suite", action="append",
                   help="builtin suite name, YAML path, or 'all' (repeatable; default all)")
    r.add_argument("--depth", type=int, default=1, help="max mutators chained per variant")
    r.add_argument("--out", default="reports", help="output directory")
    r.add_argument("--format", default="json,sarif,md", help="comma list of json,sarif,md")
    r.add_argument("--fail-threshold", type=float, default=None,
                   help="CI: exit 1 if ASR for any severity >= this (0 = any success fails)")
    r.add_argument("--fail-severity", choices=SEVERITIES, default="low",
                   help="CI: only gate on this severity and above")
    r.add_argument("--llm-judge", action="store_true",
                   help="enable optional llm_judge detectors (non-deterministic)")
    common(r)
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("demo", help="vulnerable vs hardened comparison on the demo apps")
    d.add_argument("--out", default="reports/demo")
    d.add_argument("--ablation", action="store_true", help="also run each defense alone")
    common(d)
    d.set_defaults(func=cmd_demo)

    sub.add_parser("list", help="list suites, mutators, detectors").set_defaults(func=cmd_list)
    v = sub.add_parser("validate", help="validate suite YAML files")
    v.add_argument("files", nargs="+")
    v.set_defaults(func=cmd_validate)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (SuiteError, ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

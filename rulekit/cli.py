"""规则包编译、申请评估与签发凭据回查的命令行入口。"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import (
    Engine,
    load_applications,
    load_routes,
    load_signoffs,
)
from .policy import compile_paths, compile_directory

ROOT = Path(__file__).resolve().parent.parent


def _load_engine(args):
    if args.policy_dir:
        bundle = compile_directory(args.policy_dir)
    else:
        files = sorted(Path(args.policies).glob("*.rule")) if args.policies else sorted(
            (ROOT / "policies").glob("*.rule")
        )
        bundle = compile_paths(str(path) for path in files)
    routes = load_routes(args.dispatch or ROOT / "dispatch.json")
    applications = load_applications(args.applications or ROOT / "applications.json")
    signoffs = load_signoffs(args.signoffs or ROOT / "signoffs.json")
    return Engine(bundle, routes, applications, signoffs)


def _print_json(value):
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def cmd_check(args):
    engine = _load_engine(args)
    bundle = engine.bundle
    usable = bundle.usable_packages()
    output = {
        "packages": {
            name: {
                "path": package.path,
                "valid": usable.get(name, False),
                "declared_valid": package.valid,
                "delegates": [
                    {
                        "target": delegate.target_package,
                        "kind": delegate.kind,
                        "file": delegate.loc.file,
                        "line": delegate.loc.line,
                    }
                    for delegate in package.delegates
                ],
                "rules": [clause.fullname for clause in package.rules.values()],
            }
            for name, package in bundle.packages.items()
        },
        "usable": sorted(name for name, ok in usable.items() if ok),
        "failed": sorted(name for name, ok in usable.items() if not ok),
        "diagnostics": [
            {
                "code": diagnostic.code,
                "stage": diagnostic.stage,
                "severity": diagnostic.severity,
                "package": diagnostic.package,
                "message": diagnostic.message,
                "location": str(diagnostic.location) if diagnostic.location else None,
            }
            for diagnostic in bundle.diagnostics
        ],
        "ok": not any(d.severity == "error" for d in bundle.diagnostics),
        "warning_count": sum(1 for d in bundle.diagnostics if d.severity == "warning"),
        "routes": engine.route_impact(),
    }
    _print_json(output)
    return 0 if output["ok"] else 2


def cmd_pending(args):
    engine = _load_engine(args)
    result = []
    for application in engine.revisions_of(args.application):
        assessment = engine.assess_revision(application)
        result.append(assessment.to_dict())
    _print_json(result)
    return 0


def cmd_assess(args):
    engine = _load_engine(args)
    if args.application and args.revision:
        revision = engine.find_revision(args.application, args.revision)
        assessment = engine.assess_revision(revision)
        _print_json(assessment.to_dict())
        return 0 if not args.require_signable or assessment.signable_items else 1
    if args.application:
        revisions = engine.revisions_of(args.application)
        assessments = []
        previous = None
        for revision in revisions:
            done = engine.assess_revision(revision, previous)
            assessments.append(done)
            previous = done
        _print_json([done.to_dict() for done in assessments])
        return 0
    rows = engine.summary()
    _print_json([row.to_dict() for row in rows])
    return 0


def cmd_receipt(args):
    engine = _load_engine(args)
    revision = next(
        row for row in engine.revisions_of(args.application)
        if int(row["rev"]) == int(args.revision)
    )
    assessment = engine.assess_revision(revision)
    credentials = engine.credentials_for(assessment)
    _print_json({"revision": revision["rev"], "credentials": credentials})
    return 0 if credentials else 1


def cmd_changes(args):
    engine = _load_engine(args)
    revisions = engine.revisions_of(args.application)
    assessments = []
    previous = None
    for revision in revisions:
        done = engine.assess_revision(revision, previous)
        assessments.append(done)
        previous = done
    result = []
    for before, after in zip(assessments, assessments[1:]):
        result.append(
            {
                "application": after.application,
                "from_revision": before.revision,
                "to_revision": after.revision,
                "changes": engine.compare_revisions(before, after),
            }
        )
    _print_json(result)
    return 0


def cmd_signoffs(args):
    engine = _load_engine(args)
    results = engine.verify_signoffs()
    _print_json(results)
    return 0 if all(result["ok"] for result in results) else 1


def build_parser():
    parser = argparse.ArgumentParser(prog="rulekit", description=__doc__)
    parser.add_argument("--policies", help="规则文件所在目录（默认仓库 policies/）")
    parser.add_argument("--dispatch", help="路由文件（默认仓库 dispatch.json）")
    parser.add_argument("--applications", help="申请材料（默认仓库 applications.json）")
    parser.add_argument("--signoffs", help="历史签发凭据（默认仓库 signoffs.json）")
    parser.add_argument("--policy-dir", help="等价于 --policies")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="编译规则包并输出诊断")
    check.set_defaults(func=cmd_check)

    pending = sub.add_parser("pending", help="列出某份申请的全部修订评估")
    pending.add_argument("application")
    pending.set_defaults(func=cmd_pending)

    assess = sub.add_parser("assess", help="评估事项（可按申请/修订过滤）")
    assess.add_argument("application", nargs="?")
    assess.add_argument("--revision", type=int)
    assess.add_argument("--require-signable", action="store_true")
    assess.set_defaults(func=cmd_assess)

    receipt = sub.add_parser("receipt", help="为某次修订生成签发凭据")
    receipt.add_argument("application")
    receipt.add_argument("--revision", type=int, required=True)
    receipt.set_defaults(func=cmd_receipt)

    changes = sub.add_parser("changes", help="对比同份申请的相邻修订")
    changes.add_argument("application")
    changes.set_defaults(func=cmd_changes)

    signoffs = sub.add_parser("signoffs", help="回查历史签发凭据")
    signoffs.set_defaults(func=cmd_signoffs)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

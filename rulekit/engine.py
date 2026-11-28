"""申请受理、三值评估、结论冲突与签发凭据。

核心约定：

* 申请材料中未列出的事实为未知（``None``），不得当作否定。
* 同一事实无论被多少条款引用，都只有一个取值；枚举补件时按事实名赋值。
* 两种不同结论同时生效且没有可用的覆盖授权时，事项不能签发。
* 相同结论可以由多条条款共同作为依据，凭据中保留全部来源。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .errors import Diagnostic
from .policy import (
    Clause,
    Override,
    _EvalEnv,
    _definitions_map,
    collect_fact_names,
)

MAX_COMPLETIONS = 200_000
RESULTS = ("approve", "review", "deny")


# ---------------------------------------------------------------------------
# 路由与申请解析
# ---------------------------------------------------------------------------

@dataclass
class Route:
    from_day: date
    through: date | None
    district: str
    versions: tuple
    fallback: tuple | None = None
    index: int = 0

    def covers(self, day):
        if day < self.from_day:
            return False
        return self.through is None or day <= self.through

    def to_dict(self):
        return {
            "index": self.index,
            "from_day": self.from_day.isoformat(),
            "through": self.through.isoformat() if self.through else None,
            "district": self.district,
            "versions": list(self.versions),
            "fallback": list(self.fallback) if self.fallback else None,
        }


def load_routes(path):
    rows = json.loads(Path(path).read_text(encoding="utf-8"))
    routes = []
    for index, row in enumerate(rows):
        routes.append(
            Route(
                from_day=date.fromisoformat(row["from_day"]),
                through=date.fromisoformat(row["through"]) if row.get("through") else None,
                district=row["district"],
                versions=tuple(row["versions"]),
                fallback=tuple(row["fallback"]) if row.get("fallback") else None,
                index=index,
            )
        )
    return routes


def load_applications(path):
    rows = json.loads(Path(path).read_text(encoding="utf-8"))
    return rows


def load_signoffs(path):
    path = Path(path)
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass
class RouteSelection:
    status: str  # primary | fallback | unavailable
    route: Route | None
    versions: tuple = ()
    failed_versions: list = field(default_factory=list)
    missing_versions: list = field(default_factory=list)
    message: str = ""

    def to_dict(self):
        return {
            "status": self.status,
            "route": self.route.to_dict() if self.route else None,
            "versions": list(self.versions),
            "failed_versions": self.failed_versions,
            "missing_versions": self.missing_versions,
            "message": self.message,
        }


# ---------------------------------------------------------------------------
# 评估结果结构
# ---------------------------------------------------------------------------

@dataclass
class Conflict:
    left: Clause
    right: Clause
    message: str
    conditions: dict | None = None

    def brief(self):
        return {
            "message": self.message,
            "left": self.left.brief(),
            "right": self.right.brief(),
        }


@dataclass
class Suppression:
    clause: Clause
    reason: str
    overrides: list = field(default_factory=list)

    def brief(self):
        return {
            "clause": self.clause.fullname,
            "rule_reason": self.clause.reason,
            "suppression_reason": self.reason,
            "declared_overrides": [override.brief() for override in self.overrides],
            "source": {"file": self.clause.loc.file, "line": self.clause.loc.line},
        }


@dataclass
class Displacement:
    city_clause: Clause
    region_clause: Clause
    override: Override
    delegate_facts: dict = field(default_factory=dict)

    def brief(self):
        return {
            "city_clause": self.city_clause.fullname,
            "region_clause": self.region_clause.fullname,
            "override_declared_at": {
                "file": self.override.loc.file,
                "line": self.override.loc.line,
            },
            "delegation": [
                {
                    "package": delegate.package,
                    "target": delegate.target_package,
                    "kind": delegate.kind,
                    "file": delegate.loc.file,
                    "line": delegate.loc.line,
                }
                for delegate in self.override.delegates
            ],
            "facts": self.delegate_facts,
        }


@dataclass
class Completion:
    assignment: dict
    result: str | None
    effective: list
    suppressed: list
    displacements: list
    conflicts: list
    manual: bool

    def brief(self):
        return {
            "facts": dict(self.assignment),
            "result": self.result,
            "manual": self.manual,
            "effective": [clause.fullname for clause in self.effective],
            "suppressed": [item.brief() for item in self.suppressed],
            "displacements": [item.brief() for item in self.displacements],
            "conflicts": [item.brief() for item in self.conflicts],
        }


@dataclass
class Basis:
    conditions: dict
    result: str
    clauses: list
    overrides: list = field(default_factory=list)

    def to_dict(self):
        return {
            "when": describe_conditions(self.conditions),
            "conditions": dict(self.conditions),
            "result": self.result,
            "clauses": [clause.brief() for clause in self.clauses],
            "overrides": [item.brief() for item in self.overrides],
        }


@dataclass
class Supplement:
    fact: str
    allowed_values: list
    effects: list
    changes_result: bool

    def to_dict(self):
        return {
            "fact": self.fact,
            "allowed_values": self.allowed_values,
            "changes_result": self.changes_result,
            "effects": self.effects,
        }


@dataclass
class ItemAssessment:
    application: str
    revision: int
    received: str
    item: str
    kind: str
    district: str
    versions: tuple = ()
    route: RouteSelection | None = None
    status: str = "unavailable"  # signable|pending|blocked|manual|unavailable|invalid
    conclusion: str | None = None
    possible_results: list = field(default_factory=list)
    completions: int = 0
    relevant_facts: list = field(default_factory=list)
    established_facts: dict = field(default_factory=dict)
    unknown_facts: list = field(default_factory=list)
    established_clauses: list = field(default_factory=list)
    basis: list = field(default_factory=list)
    conflicts: list = field(default_factory=list)
    possible_conflicts: list = field(default_factory=list)
    supplements: list = field(default_factory=list)
    suppressed: list = field(default_factory=list)
    displacements: list = field(default_factory=list)
    input_errors: list = field(default_factory=list)
    diagnostics: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    @property
    def signable(self):
        return self.status == "signable"

    def clause_names(self):
        if self.status == "signable":
            union = set()
            for entry in self.basis:
                union.update(clause.fullname for clause in entry.clauses)
            return sorted(union)
        return []

    def to_dict(self):
        return {
            "application": self.application,
            "revision": self.revision,
            "received": self.received,
            "item": self.item,
            "kind": self.kind,
            "district": self.district,
            "versions": list(self.versions),
            "route": self.route.to_dict() if self.route else None,
            "status": self.status,
            "signable": self.signable,
            "conclusion": self.conclusion,
            "possible_results": self.possible_results,
            "completions": self.completions,
            "relevant_facts": self.relevant_facts,
            "established_facts": self.established_facts,
            "unknown_facts": self.unknown_facts,
            "established_clauses": [clause.brief() for clause in self.established_clauses],
            "basis": [entry.to_dict() for entry in self.basis],
            "conflicts": [conflict.brief() for conflict in self.conflicts],
            "possible_conflicts": [conflict.brief() for conflict in self.possible_conflicts],
            "supplements": [supplement.to_dict() for supplement in self.supplements],
            "suppressed": [item.brief() for item in self.suppressed],
            "displacements": [item.brief() for item in self.displacements],
            "input_errors": self.input_errors,
            "diagnostics": [str(d) for d in self.diagnostics],
            "notes": self.notes,
        }


@dataclass
class RevisionAssessment:
    application: str
    revision: int
    received: str
    items: list = field(default_factory=list)

    @property
    def signable_items(self):
        return [item for item in self.items if item.signable]

    def to_dict(self):
        return {
            "application": self.application,
            "revision": self.revision,
            "received": self.received,
            "items": [item.to_dict() for item in self.items],
        }


def describe_conditions(conditions):
    if not conditions:
        return "当前材料"
    parts = []
    for name in sorted(conditions):
        value = conditions[name]
        if value is True:
            parts.append(f"{name} == true")
        elif value is False:
            parts.append(f"{name} == false")
        else:
            parts.append(f'{name} == "{value}"')
    return " and ".join(parts)


def format_value(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return f'"{value}"'


# ---------------------------------------------------------------------------
# 引擎
# ---------------------------------------------------------------------------

class Engine:
    def __init__(self, bundle, routes=None, applications=None, signoffs=None):
        self.bundle = bundle
        self.routes = routes or []
        self.applications = applications or []
        self.signoffs = signoffs or []

    # -- 路由 ---------------------------------------------------------------

    def match_routes(self, district, received):
        candidates = [
            route
            for route in self.routes
            if route.district == district and route.covers(received)
        ]
        return candidates

    def select_route(self, district, received):
        candidates = self.match_routes(district, received)
        if not candidates:
            return RouteSelection(
                status="unavailable",
                route=None,
                message=f"收件日 {received} 与辖区 {district} 没有匹配的路由",
            )
        if len(candidates) > 1:
            return RouteSelection(
                status="unavailable",
                route=None,
                message=(
                    f"收件日 {received} 与辖区 {district} 匹配了 {len(candidates)} 条路由，"
                    "要求恰好一条"
                ),
            )
        route = candidates[0]
        ok, failed = self.bundle.runnable(route.versions)
        missing = [name for name in route.versions if name not in self.bundle.packages]
        if ok:
            return RouteSelection(status="primary", route=route, versions=route.versions)
        if route.fallback:
            fallback_ok, fallback_failed = self.bundle.runnable(route.fallback)
            fallback_missing = [
                name for name in route.fallback if name not in self.bundle.packages
            ]
            if fallback_ok:
                return RouteSelection(
                    status="fallback",
                    route=route,
                    versions=route.fallback,
                    failed_versions=failed + missing,
                    message=(
                        "路由列出的版本 "
                        + ", ".join(failed + missing)
                        + " 未通过检查，已按路由明确列出的 fallback 办理"
                    ),
                )
            return RouteSelection(
                status="unavailable",
                route=route,
                failed_versions=failed + missing + fallback_failed + fallback_missing,
                message=(
                    "路由列出的版本 "
                    + ", ".join(failed + missing)
                    + " 未通过检查，且回退版本 "
                    + ", ".join(fallback_failed + fallback_missing)
                    + " 也不可用"
                ),
            )
        return RouteSelection(
            status="unavailable",
            route=route,
            failed_versions=failed + missing,
            missing_versions=missing,
            message=(
                "路由列出的版本 "
                + ", ".join(failed + missing)
                + " 未通过检查，且路由没有列出可用的 fallback"
            ),
        )

    def route_impact(self):
        """列出每条路由：哪些事项能按已生效版本正常办理，哪些被阻断。

        规则包未通过检查时，只有依赖该包且无法按路由正常版本办理的事项受影响；
        路由明确列出可用 fallback 的，仍可办理并注明回退。
        """
        rows = []
        for route in self.routes:
            ok, failed = self.bundle.runnable(route.versions)
            missing = [name for name in route.versions if name not in self.bundle.packages]
            entry = {
                "route": route.to_dict(),
                "status": "ok" if ok else "blocked",
                "missing_versions": missing,
                "failed_versions": [name for name in route.versions if not self.bundle.usable_packages().get(name, name in missing)],
            }
            if not ok and route.fallback:
                fallback_ok, fallback_failed = self.bundle.runnable(route.fallback)
                entry["fallback"] = {
                    "versions": list(route.fallback),
                    "usable": fallback_ok,
                    "failed_versions": fallback_failed,
                }
                entry["status"] = "fallback" if fallback_ok else "blocked"
            affected = [
                {
                    "application": row["id"],
                    "revision": row["rev"],
                    "items": [
                        item["id"]
                        for item in row["items"]
                        if item["district"] == route.district
                        and route.covers(date.fromisoformat(row["received"]))
                    ],
                }
                for row in self.applications
                if route.covers(date.fromisoformat(row["received"]))
            ]
            entry["matched_requests"] = [item for item in affected if item["items"]]
            rows.append(entry)
        return rows

    # -- 事实与条款收集 -----------------------------------------------------

    def _version_packages(self, versions):
        return [self.bundle.packages[name] for name in versions if name in self.bundle.packages]

    def _version_fact_types(self, versions):
        """适用版本及其导入包内的事实声明；同名事实类型已由编译期保证一致。"""
        types = {}
        seen = set()
        pending = list(versions)
        while pending:
            name = pending.pop()
            if name in seen or name not in self.bundle.packages:
                continue
            seen.add(name)
            package = self.bundle.packages[name]
            for fact_name, fact_type in package.facts.items():
                types.setdefault(fact_name, fact_type)
            pending.extend(package.aliases.values())
        return types

    @staticmethod
    def _split_versions(packages):
        # 带任何 delegate 声明的包是授权方（市包）；其余为区包。
        cities = [package for package in packages if package.delegates]
        regions = [package for package in packages if not package.delegates]
        return cities, regions

    def _collect_relevant_facts(self, versions, kind, city_packages, region_packages):
        names = set()
        for package in city_packages + region_packages:
            for clause in package.rules.values():
                if clause.kind == kind:
                    names |= collect_fact_names(clause.condition, self.bundle)
            for override in package.overrides:
                if override.source_clause is None or override.source_clause.kind != kind:
                    continue
                # 覆盖是否成立取决于授权条件，因此也是本事项的相关事实。
                for delegate in override.delegates:
                    if delegate.condition is not None:
                        names |= collect_fact_names(delegate.condition, self.bundle)
        for package in city_packages:
            for delegate in package.delegates:
                if delegate.kind == kind and delegate.target_package in versions:
                    if delegate.condition is not None:
                        names |= collect_fact_names(delegate.condition, self.bundle)
        return names

    def _override_authorized(self, override, env):
        """下放声明界定可覆盖的空间；多条声明之间取并集。"""
        if not override.delegates:
            return False
        values = [delegate.condition.eval(env) for delegate in override.delegates]
        return any(value is True for value in values)

    def _delegate_facts(self, override, env):
        conditions = {}
        for delegate in override.delegates:
            if delegate.condition is None or delegate.condition.eval(env) is not True:
                continue
            for name in collect_fact_names(delegate.condition, self.bundle):
                value = env.fact(name)
                if value is not None:
                    conditions[name] = value
        return conditions

    def _evaluate_completion(
        self, versions, kind, assignment, city_packages, region_packages
    ):
        definitions = _definitions_map(self.bundle)
        env = _EvalEnv(dict(assignment), dict(definitions))

        city_clauses = []
        region_clauses = []
        for package in city_packages:
            for clause in package.rules.values():
                if clause.kind == kind and clause.condition.eval(env) is True:
                    city_clauses.append(clause)
        for package in region_packages:
            for clause in package.rules.values():
                if clause.kind == kind and clause.condition.eval(env) is True:
                    region_clauses.append(clause)

        city_applicable = list(city_clauses)
        displaced_targets = []
        displacements = []
        effective_region = []
        suppressed = []

        # 先确定每条区条款能否凭授权压过某条确实同时适用的市条款。
        # 只要有一条授权覆盖成立，该市条款就被移出；区包之间不默认排优先级。
        for clause in region_clauses:
            authorized = []
            for override in clause.overrides:
                target = override.target_clause
                if target is None or target.package not in versions:
                    continue
                if target not in city_applicable:
                    continue
                if self._override_authorized(override, env):
                    authorized.append((target, override))
            if authorized:
                effective_region.append(clause)
                for target, override in authorized:
                    if target not in displaced_targets:
                        displaced_targets.append(target)
                    displacements.append(
                        Displacement(
                            city_clause=target,
                            region_clause=clause,
                            override=override,
                            delegate_facts=self._delegate_facts(override, env),
                        )
                    )
            elif city_applicable:
                suppressed.append(
                    Suppression(
                        clause=clause,
                        reason="市条款适用且该区条款没有可用的授权覆盖",
                        overrides=list(clause.overrides),
                    )
                )
            else:
                covered = any(
                    delegate.kind == kind
                    and delegate.target_package == clause.package
                    and delegate.condition is not None
                    and delegate.condition.eval(env) is True
                    for city in city_packages
                    for delegate in city.delegates
                )
                if covered:
                    effective_region.append(clause)
                else:
                    suppressed.append(
                        Suppression(
                            clause=clause,
                            reason="市级没有下放该事项，区条款不能单独改变结果",
                            overrides=list(clause.overrides),
                        )
                    )

        effective_city = [c for c in city_applicable if c not in displaced_targets]
        effective = effective_city + effective_region
        conflicts = []
        for i in range(len(effective)):
            for j in range(i + 1, len(effective)):
                if effective[i].result != effective[j].result:
                    conflicts.append(
                        Conflict(
                            left=effective[i],
                            right=effective[j],
                            message=(
                                f"条款 {effective[i].fullname} 给出 {effective[i].result}，"
                                f"条款 {effective[j].fullname} 给出 {effective[j].result}，"
                                "两者互斥且没有可用的授权关系"
                            ),
                        )
                    )

        if conflicts:
            result = None
        elif effective:
            result = effective[0].result
        else:
            result = None

        return Completion(
            assignment=dict(assignment),
            result=result,
            effective=effective,
            suppressed=suppressed,
            displacements=displacements,
            conflicts=conflicts,
            manual=not effective and not conflicts,
        )

    # -- 单事项评估 ---------------------------------------------------------

    def assess_item(self, application, revision, item, previous=None):
        received = date.fromisoformat(revision["received"])
        item_id = item["id"]
        district = item["district"]
        kind = item["kind"]
        facts = dict(item.get("facts") or {})

        assessment = ItemAssessment(
            application=application,
            revision=int(revision["rev"]),
            received=revision["received"],
            item=item_id,
            kind=kind,
            district=district,
        )

        route = self.select_route(district, received)
        assessment.route = route
        assessment.versions = route.versions
        if route.status == "unavailable":
            assessment.status = "unavailable"
            assessment.diagnostics.append(
                Diagnostic(
                    "route-unavailable",
                    route.message,
                    package=None,
                    stage="application",
                )
            )
            assessment.notes.append(route.message)
            return assessment
        if route.status == "fallback":
            assessment.notes.append(route.message)

        versions = route.versions

        # 材料取值检查：只检查路由版本实际引用的事实；与本次办理无关的
        # 旧事实即使口径不同，也不应阻断当前事项。
        own_types = self._version_fact_types(versions)
        for name, value in facts.items():
            declared = own_types.get(name)
            if declared is None:
                if name in self.bundle.fact_types:
                    continue
                assessment.input_errors.append(
                    f"事实 {name!r} 未在本次适用版本中声明"
                )
                continue
            if declared.kind == "bool":
                if not isinstance(value, bool):
                    assessment.input_errors.append(
                        f"事实 {name} 应为 bool，实际为 {value!r}"
                    )
            else:
                if not isinstance(value, str) or value not in declared.values:
                    assessment.input_errors.append(
                        f"事实 {name} 应为 {declared.describe()}，实际为 {value!r}"
                    )
        if assessment.input_errors:
            assessment.status = "invalid"
            for message in assessment.input_errors:
                assessment.diagnostics.append(
                    Diagnostic("invalid-input", message, stage="application")
                )
            return assessment

        packages = self._version_packages(versions)
        city_packages, region_packages = self._split_versions(packages)
        if not city_packages:
            assessment.notes.append("路由版本中没有带下放声明的市级包，按同级条款评估")

        relevant = self._collect_relevant_facts(
            versions, kind, city_packages, region_packages
        )
        for name in sorted(relevant):
            if name not in self.bundle.fact_types:
                assessment.status = "invalid"
                assessment.input_errors.append(f"事实 {name} 没有可用的类型声明")
                assessment.diagnostics.append(
                    Diagnostic(
                        "unknown-fact-type",
                        f"事实 {name} 没有可用的类型声明",
                        stage="application",
                    )
                )
                return assessment
        assessment.relevant_facts = sorted(relevant)
        assessment.established_facts = {
            name: facts[name] for name in sorted(relevant) if name in facts
        }
        unknown = sorted(name for name in relevant if name not in facts)
        assessment.unknown_facts = unknown

        domains = []
        for name in unknown:
            fact_type = self.bundle.fact_types.get(name)
            if fact_type is None:
                assessment.status = "invalid"
                assessment.input_errors.append(f"事实 {name} 没有可用的类型声明")
                assessment.diagnostics.append(
                    Diagnostic(
                        "unknown-fact-type",
                        f"事实 {name} 没有可用的类型声明",
                        stage="application",
                    )
                )
                return assessment
            domains.append([(name, value) for value in fact_type.domain()])

        count = 1
        for domain in domains:
            count *= len(domain)
        if count > MAX_COMPLETIONS:
            assessment.status = "pending"
            assessment.diagnostics.append(
                Diagnostic(
                    "analysis-too-large",
                    f"补件组合数 {count} 超过上限 {MAX_COMPLETIONS}，无法给出签发结论",
                    stage="application",
                )
            )
            assessment.notes.append(
                "未知事实的组合过多，未做穷举；收件员需要人工确认补件范围"
            )
            return assessment

        import itertools

        completions = []
        for combination in itertools.product(*domains) if domains else [()]:
            assignment = dict(facts)
            assignment.update(dict(combination))
            completions.append(
                self._evaluate_completion(
                    versions, kind, assignment, city_packages, region_packages
                )
            )
        assessment.completions = len(completions)

        conflict_completions = [c for c in completions if c.conflicts]
        clean = [c for c in completions if not c.conflicts]
        manual_completions = [c for c in clean if c.manual]
        results = {c.result for c in clean if c.result is not None}
        any_conflict = bool(conflict_completions)
        all_conflict = bool(completions) and len(conflict_completions) == len(completions)

        # 明确适用/确定结论的交集
        effective_sets = [set(c.effective) for c in completions]
        common = set.intersection(*effective_sets) if effective_sets else set()
        assessment.established_clauses = sorted(common, key=lambda c: c.fullname)
        assessment.suppressed = sorted(
            {item.clause for c in completions for item in c.suppressed},
            key=lambda c: c.fullname,
        )
        assessment.displacements = sorted(
            {
                (d.city_clause.fullname, d.region_clause.fullname): d
                for c in completions
                for d in c.displacements
            }.items()
        )
        assessment.displacements = [value for _, value in assessment.displacements]

        if all_conflict:
            assessment.status = "blocked"
            assessment.conflicts = self._merge_conflicts(conflict_completions)
            assessment.notes.append("已有事实下条款结论互斥，事项不能进入签发")
        elif not unknown and not clean:
            assessment.status = "manual"
            assessment.notes.append("无适用条款的事项待人工审查")
        elif (
            not unknown
            and clean
            and manual_completions
            and all(c.manual for c in clean)
        ):
            assessment.status = "manual"
            assessment.notes.append("当前事实下没有适用条款，待人工审查")
        elif clean and not any_conflict and not manual_completions and len(results) == 1:
            # 所有允许的补件结果都得到同一结论：收件员可以继续，
            # 凭据用 basis 说明各条款在什么条件下成为依据。
            assessment.status = "signable"
            assessment.conclusion = results.pop()
            assessment.basis = self._build_basis(clean, unknown)
            if unknown:
                assessment.notes.append(
                    "尚未补齐的取值不会改变结论；凭据按条件列出各条款何时成为依据"
                )
        else:
            assessment.status = "pending"
            assessment.possible_results = sorted(results)
            if any_conflict:
                assessment.possible_conflicts = self._merge_conflicts(conflict_completions)
                assessment.notes.append(
                    "补件后的某些取值会触发条款冲突；在补齐前已有的建议不能用于签发"
                )
            if len(results) > 1:
                assessment.notes.append(
                    "补件取值不同会得到不同结论，需要先补齐再签发"
                )
            if manual_completions:
                assessment.notes.append(
                    "部分补件取值下没有适用条款；该部分需要人工审查"
                )
                if not unknown:
                    assessment.notes.append("已有事实下没有适用条款，待人工审查")

        assessment.supplements = self._build_supplements(completions, unknown)
        return assessment

    @staticmethod
    def _merge_conflicts(completions):
        seen = set()
        merged = []
        for completion in completions:
            for conflict in completion.conflicts:
                key = (
                    conflict.left.fullname,
                    conflict.right.fullname,
                )
                if key in seen:
                    continue
                seen.add(key)
                merged.append(conflict)
        return merged

    @staticmethod
    def _build_basis(completions, unknown):
        groups = {}
        for completion in completions:
            key = (
                completion.result,
                tuple(sorted(clause.fullname for clause in completion.effective)),
            )
            groups.setdefault(key, []).append(completion)
        basis = []
        for (result, _), members in sorted(groups.items(), key=lambda item: item[0][1]):
            conditions = {}
            for name in unknown:
                values = {member.assignment[name] for member in members}
                if len(values) == 1:
                    value = values.pop()
                    conditions[name] = value
            unique_clauses = {}
            for member in members:
                for clause in member.effective:
                    unique_clauses.setdefault(clause.fullname, clause)
            displacements = {}
            for member in members:
                for displacement in member.displacements:
                    displacements.setdefault(
                        (displacement.city_clause.fullname, displacement.region_clause.fullname),
                        displacement,
                    )
            basis.append(
                Basis(
                    conditions=conditions,
                    result=result,
                    clauses=sorted(unique_clauses.values(), key=lambda c: c.fullname),
                    overrides=list(displacements.values()),
                )
            )
        return basis

    def _build_supplements(self, completions, unknown):
        supplements = []
        for name in unknown:
            fact_type = self.bundle.fact_types[name]
            effects = {}
            for value in fact_type.domain():
                subset = [c for c in completions if c.assignment[name] == value]
                results = sorted(
                    {c.result for c in subset if not c.conflicts and c.result}
                )
                has_conflict = any(c.conflicts for c in subset)
                manual = any(c.manual for c in subset)
                effects[format_value(value)] = {
                    "results": results,
                    "conflict": has_conflict,
                    "manual": manual,
                    "clauses": sorted(
                        {clause.fullname for c in subset for clause in c.effective}
                    ),
                }
            changes = (
                len({tuple(env["results"]) for env in effects.values()}) > 1
                or len({env["conflict"] for env in effects.values()}) > 1
                or len({env["manual"] for env in effects.values()}) > 1
            )
            supplements.append(
                Supplement(
                    fact=name,
                    allowed_values=[format_value(value) for value in fact_type.domain()],
                    effects=[
                        {"value": key, **value} for key, value in effects.items()
                    ],
                    changes_result=changes,
                )
            )
        return supplements

    # -- 申请与修订 ---------------------------------------------------------

    def _revision_items(self, revision):
        return revision.get("items") or []

    def assess_revision(self, revision, previous=None):
        result = RevisionAssessment(
            application=revision["id"],
            revision=int(revision["rev"]),
            received=revision["received"],
        )
        for item in revision["items"]:
            previous_item = None
            if previous is not None:
                previous_item = next(
                    (entry for entry in previous.items if entry.item == item["id"]), None
                )
            result.items.append(
                self.assess_item(revision["id"], revision, item, previous_item)
            )
        return result

    def revisions_of(self, application):
        return sorted(
            [row for row in self.applications if row["id"] == application],
            key=lambda row: int(row["rev"]),
        )

    def assess_application(self, application):
        revisions = self.revisions_of(application)
        if not revisions:
            raise KeyError(f"没有申请 {application}")
        assessments = []
        previous = None
        for revision in revisions:
            assessment = self.assess_revision(revision, previous)
            assessments.append(assessment)
            previous = assessment
        return assessments

    def find_revision(self, application, revision):
        for row in self.revisions_of(application):
            if int(row["rev"]) == int(revision):
                return row
        raise KeyError(f"申请 {application} 没有修订 {revision}")

    # -- 签发凭据 -----------------------------------------------------------

    def credentials_for(self, assessment, receipt_prefix="S"):
        credentials = []
        for item in assessment.items:
            if not item.signable:
                continue
            credentials.append(
                {
                    "receipt": f"{receipt_prefix}-{item.application}-{item.item}-r{item.revision}",
                    "application": item.application,
                    "item": item.item,
                    "revision": item.revision,
                    "received": item.received,
                    "versions": list(item.versions),
                    "result": item.conclusion,
                    "clauses": item.clause_names(),
                    "basis": [entry.to_dict() for entry in item.basis],
                    "route": item.route.to_dict() if item.route else None,
                    "notes": item.notes,
                }
            )
        return credentials

    def verify_signoff(self, record):
        """回查历史签发凭据：按其记录的材料修订重新计算并比对。"""
        application = record["application"]
        revision = self.find_revision(application, record["revision"])
        item_row = next(
            (item for item in revision["items"] if item["id"] == record["item"]), None
        )
        result = {"receipt": record.get("receipt"), "application": application,
                  "item": record.get("item"), "revision": record.get("revision")}
        if item_row is None:
            result.update(ok=False, problems=["修订中找不到该事项"])
            return result
        assessment = self.assess_item(application, revision, item_row)
        problems = []
        if assessment.status != "signable":
            problems.append(f"重算状态为 {assessment.status}，不是可签发")
        if assessment.conclusion != record.get("result"):
            problems.append(
                f"重算结论 {assessment.conclusion} 与凭据 {record.get('result')} 不一致"
            )
        computed = set(assessment.clause_names())
        recorded = set(record.get("clauses") or [])
        if not recorded <= computed:
            problems.append(
                "凭据中的条款 "
                + ", ".join(sorted(recorded - computed))
                + " 不在当前重算依据中"
            )
        if set(record.get("versions") or []) != set(assessment.versions):
            problems.append(
                "凭据版本 "
                + ", ".join(record.get("versions") or [])
                + " 与路由版本 "
                + ", ".join(assessment.versions)
                + " 不一致"
            )
        result.update(
            ok=not problems,
            problems=problems,
            computed={
                "status": assessment.status,
                "conclusion": assessment.conclusion,
                "clauses": assessment.clause_names(),
                "versions": list(assessment.versions),
            },
        )
        return result

    def verify_signoffs(self):
        return [self.verify_signoff(record) for record in self.signoffs]

    # -- 修订对比 -----------------------------------------------------------

    def compare_revisions(self, previous, current):
        """对比相邻修订，并区分已签发决定与未签发建议。

        ``causes`` 把变化归到三类来源之一或多项：材料、适用版本、授权/条款重叠。
        已签发事项若出现在修订里，按原修订保留（见 ``signed_revisions``）；
        ``basis_current`` 说明旧理由在最新材料下是否仍可作依据。
        """
        changes = []
        signed_items = {}
        for record in self.signoffs:
            signed_items.setdefault((record["application"], record["item"]), []).append(record)

        for item in current.items:
            old = next((entry for entry in previous.items if entry.item == item.item), None)
            change = {
                "item": item.item,
                "previous_status": old.status if old else None,
                "status": item.status,
                "previous_conclusion": old.conclusion if old else None,
                "conclusion": item.conclusion,
                "signed_revisions": [],
                "causes": [],
                "basis_current": None,
            }
            signed = signed_items.get((item.application, item.item), [])
            change["signed_revisions"] = [record["revision"] for record in signed]
            if old is not None:
                fact_changes = self._fact_changes(old.established_facts, item.established_facts)
                version_changes = list(old.versions) != list(item.versions)
                clause_changes = (
                    sorted(c.fullname for c in old.established_clauses)
                    != sorted(c.fullname for c in item.established_clauses)
                )
                if fact_changes:
                    change["causes"].append({"kind": "materials", "details": fact_changes})
                if version_changes:
                    change["causes"].append(
                        {
                            "kind": "versions",
                            "from": list(old.versions),
                            "to": list(item.versions),
                        }
                    )

                outcome_changed = (old.status, old.conclusion) != (item.status, item.conclusion)
                if not fact_changes and not version_changes and (outcome_changed or clause_changes):
                    change["causes"].append(
                        {
                            "kind": "authority-overlap",
                            "details": "材料与适用版本未变，变化来自条款重叠或授权关系",
                            "clauses_before": sorted(c.fullname for c in old.established_clauses),
                            "clauses_after": sorted(c.fullname for c in item.established_clauses),
                        }
                    )
                elif clause_changes and (fact_changes or version_changes):
                    change["causes"].append(
                        {
                            "kind": "authority-overlap",
                            "details": "材料或版本变化触发条款重叠/授权关系的变化",
                            "clauses_before": sorted(c.fullname for c in old.established_clauses),
                            "clauses_after": sorted(c.fullname for c in item.established_clauses),
                        }
                    )

                change["conflicts_added"] = [
                    conflict.brief() for conflict in item.conflicts
                    if not old or conflict.left.fullname not in {
                        other.left.fullname for other in old.conflicts
                    }
                ]
                change["possible_conflicts_added"] = [
                    conflict.brief() for conflict in item.possible_conflicts
                    if not old or conflict.left.fullname not in {
                        other.left.fullname for other in old.possible_conflicts
                    }
                ]
                if signed:
                    change["basis_current"] = self._basis_continuity(old, item, signed)
            changes.append(change)
        return changes

    @staticmethod
    def _fact_changes(previous_facts, current_facts):
        details = []
        names = set(previous_facts) | set(current_facts)
        for name in sorted(names):
            if name not in current_facts:
                details.append({"fact": name, "from": previous_facts[name], "to": None})
            elif name not in previous_facts:
                details.append({"fact": name, "from": None, "to": current_facts[name]})
            elif previous_facts[name] != current_facts[name]:
                details.append(
                    {"fact": name, "from": previous_facts[name], "to": current_facts[name]}
                )
        return details

    def _basis_continuity(self, previous, current, signed_records):
        previous_clauses = set()
        for record in signed_records:
            previous_clauses.update(record.get("clauses") or [])
        current_clauses = set(current.clause_names())
        still = previous_clauses <= current_clauses if current.status == "signable" else False
        return {
            "signed_clauses": sorted(previous_clauses),
            "current_status": current.status,
            "current_clauses": sorted(current_clauses),
            "still_current_basis": still,
            "note": (
                "已签发的决定按原修订保留；旧理由仍是当前依据"
                if still
                else "已签发的决定按原修订保留；旧理由不再构成当前材料下的依据"
            ),
        }

    # -- 汇总 ---------------------------------------------------------------

    def summary(self):
        rows = []
        for revision in self.applications:
            assessment = self.assess_revision(revision)
            for item in assessment.items:
                rows.append(item)
        return rows

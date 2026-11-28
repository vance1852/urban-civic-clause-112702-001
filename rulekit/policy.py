"""规则包的解析、名称解析、类型检查与静态授权检查。

编译分两类诊断：

``stage="package"``
    声明本身的问题：语法、重复包/条款、未知名称、类型不符、定义成环、
    覆盖声明缺失授权、覆盖范围在任何事实下都不可达等。
``stage="application"``
    只有具体申请事实才会相遇的问题：同时适用且结论互斥、无适用条款等。

区条款只有在市包 ``delegate`` 明示的范围内才能压过市条款。覆盖声明缺少
对应的下放声明，或下放条件与覆盖条件在全部允许事实上都不可同时成立，
都在编译期作为声明错误上报。
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field
from pathlib import Path

from .errors import Diagnostic, Location
from .expr import (
    And,
    Compare,
    ExprSyntaxError,
    Literal,
    Name,
    Not,
    Or,
    StaticEnv,
    parse_condition,
)

PACKAGE_NAME = r"[A-Za-z0-9_]+@[0-9]+"
IDENT = r"[A-Za-z_][A-Za-z0-9_-]*"

_PACKAGE_RE = re.compile(rf"package\s+({PACKAGE_NAME})\s*$")
_USE_RE = re.compile(rf"use\s+({PACKAGE_NAME})\s+as\s+({IDENT})\s*$")
_FACT_BOOL_RE = re.compile(rf"fact\s+({IDENT})\s*:\s*bool\s*$")
_FACT_ENUM_RE = re.compile(rf"fact\s+({IDENT})\s*:\s*enum\s*\(([^)]*)\)\s*$")
_DEFINE_RE = re.compile(rf"define\s+({IDENT})\s*:=\s*(.*)$")
_RULE_RE = re.compile(
    rf'rule\s+({IDENT})\s+({IDENT})\s+when\s+(.*?)\s*->\s*(approve|review|deny)'
    rf'\s+reason\s+"((?:[^"\\]|\\.)*)"\s*$'
)
_DELEGATE_RE = re.compile(rf"delegate\s+({PACKAGE_NAME})\s+({IDENT})\s+when\s+(.*)$")
_OVERRIDE_RE = re.compile(rf"overrides\s+({IDENT})\s+({PACKAGE_NAME})\.({IDENT})\s*$")
_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')

ENUMERATION_LIMIT = 200_000


def _unescape(text):
    return re.sub(
        r"\\(.)",
        lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(1), m.group(1)),
        text,
    )


def _strip_comment(text):
    in_string = False
    escaped = False
    for i, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_string:
            escaped = True
        elif ch == '"':
            in_string = not in_string
        elif ch == "#" and not in_string:
            return text[:i]
    return text


@dataclass(frozen=True)
class FactType:
    kind: str  # "bool" | "enum"
    values: tuple = ()

    def describe(self):
        if self.kind == "bool":
            return "bool"
        return "enum(" + ", ".join(self.values) + ")"

    def domain(self):
        return (False, True) if self.kind == "bool" else self.values

    @property
    def json_values(self):
        return [False, True] if self.kind == "bool" else list(self.values)


@dataclass(eq=False)
class Definition:
    package: str
    name: str
    expr: object
    loc: Location
    result_type: object = None  # FactType | ("literal", str) | None


@dataclass(eq=False)
class Delegate:
    package: str
    target_package: str
    kind: str
    condition: object
    loc: Location


@dataclass(eq=False)
class Clause:
    package: str
    cid: str
    kind: str
    condition: object
    result: str
    reason: str
    loc: Location
    overrides: list = field(default_factory=list)  # Override

    @property
    def fullname(self):
        return f"{self.package}.{self.cid}"

    def brief(self):
        return {
            "clause": self.fullname,
            "kind": self.kind,
            "result": self.result,
            "reason": self.reason,
            "file": self.loc.file,
            "line": self.loc.line,
        }


@dataclass(eq=False)
class Override:
    package: str
    clause_id: str
    target_fullname: str
    loc: Location
    source_clause: Clause | None = None
    target_clause: Clause | None = None
    delegates: list = field(default_factory=list)

    def brief(self):
        return {
            "source_clause": self.source_clause.fullname if self.source_clause else self.clause_id,
            "target_clause": self.target_fullname,
            "authorized_by": [
                {
                    "package": delegate.package,
                    "target": delegate.target_package,
                    "kind": delegate.kind,
                    "file": delegate.loc.file,
                    "line": delegate.loc.line,
                }
                for delegate in self.delegates
            ],
            "declared_at": {"file": self.loc.file, "line": self.loc.line},
        }


@dataclass(eq=False)
class PolicyPackage:
    name: str
    version: int
    path: str
    aliases: dict = field(default_factory=dict)
    facts: dict = field(default_factory=dict)
    definitions: dict = field(default_factory=dict)
    rules: dict = field(default_factory=dict)
    delegates: list = field(default_factory=list)
    overrides: list = field(default_factory=list)
    valid: bool = True
    diagnostics: list = field(default_factory=list)

    @property
    def region(self):
        return self.name.split("@", 1)[0]

    def rules_for(self, kind):
        return [clause for clause in self.rules.values() if clause.kind == kind]


@dataclass
class Bundle:
    packages: dict = field(default_factory=dict)
    fact_types: dict = field(default_factory=dict)
    diagnostics: list = field(default_factory=list)

    def package(self, name):
        return self.packages.get(name)

    def package_diagnostics(self, name):
        return [d for d in self.diagnostics if d.package == name]

    def failed_packages(self):
        """自身声明失败，或依赖的包失败的包。"""
        failed = {name for name, pkg in self.packages.items() if not pkg.valid}
        changed = True
        while changed:
            changed = False
            for name, pkg in self.packages.items():
                if name in failed:
                    continue
                for target in pkg.aliases.values():
                    if target not in self.packages or target in failed:
                        failed.add(name)
                        changed = True
                        break
                for override in pkg.overrides:
                    target_pkg = override.target_fullname.split(".", 1)[0]
                    if target_pkg not in self.packages or target_pkg in failed:
                        failed.add(name)
                        changed = True
                        break
        return failed

    def usable_packages(self):
        failed = self.failed_packages()
        return {name: name not in failed for name in self.packages}

    def definitions(self):
        return {
            (pkg.name, definition.name): definition
            for pkg in self.packages.values()
            for definition in pkg.definitions.values()
        }

    def runnable(self, versions):
        """路线列出的版本是否全部可用。缺失或声明失败的包都不可用。"""
        usable = self.usable_packages()
        missing = [name for name in versions if name not in self.packages]
        if missing:
            return False, missing
        failed = [name for name in versions if not usable.get(name, False)]
        return (not failed), failed


class _EvalEnv(StaticEnv):
    def __init__(self, facts, definitions):
        # definitions 是 {(包名, 定义名): Definition}；求值缓存单独存放。
        super().__init__(facts, {})
        self._definition_exprs = {
            key: definition.expr for key, definition in definitions.items()
        }

    def definition(self, package, name):
        key = (package, name)
        if key not in self._definitions:
            expression = self._definition_exprs[key]
            self._definitions[key] = expression.eval(self)
        return self._definitions[key]


def _definitions_map(bundle):
    return {
        (pkg.name, definition.name): definition
        for pkg in bundle.packages.values()
        for definition in pkg.definitions.values()
    }


def make_env(bundle, facts):
    definitions = _definitions_map(bundle)
    return _EvalEnv(dict(facts), definitions)


def collect_fact_names(expr, bundle, stack=None):
    """收集表达式并跟随定义引用后依赖的全部事实名。"""
    stack = stack or set()
    names = set()
    for node in expr.walk():
        if isinstance(node, Name) and node.target:
            if node.target[0] == "fact":
                names.add(node.target[1])
            elif node.target[0] == "def":
                key = (node.target[1], node.target[2])
                if key in stack:
                    continue
                definition = bundle.packages.get(key[0], PolicyPackage("", 0, "")).definitions.get(key[1])
                if definition is not None:
                    names |= collect_fact_names(definition.expr, bundle, stack | {key})
    return names


def _enum_values(text, loc, diagnostics, package):
    values = []
    for piece in text.split(","):
        piece = piece.strip()
        if not piece:
            continue
        # 协议要求双引号；样例资料也使用裸标识符，两种写法都接受。
        match = _STRING.fullmatch(piece) or re.fullmatch(IDENT, piece)
        if not match:
            diagnostics.append(
                Diagnostic(
                    "syntax",
                    f"枚举值必须使用双引号或标识符：{piece!r}",
                    loc,
                    package,
                )
            )
            continue
        value = _unescape(match.group(1)) if match.re is _STRING else piece
        if value in values:
            diagnostics.append(
                Diagnostic("duplicate-enum-value", f"枚举值 {value!r} 重复", loc, package)
            )
        values.append(value)
    if not values:
        diagnostics.append(Diagnostic("syntax", "enum 至少需要一个值", loc, package))
    return tuple(values)


def _parse_expression(text, loc, diagnostics, package):
    try:
        return parse_condition(text, loc)
    except ExprSyntaxError as exc:
        diagnostics.append(
            Diagnostic(
                "syntax",
                f"条件表达式无法解析：{exc.message}",
                Location(loc.file, loc.line, exc.column),
                package,
            )
        )
        return None


def _parse_file(path, diagnostics):
    pkg = None
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        diagnostics.append(
            Diagnostic("io", f"无法读取规则文件：{exc}", Location(str(path), 1))
        )
        return None

    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        loc = Location(str(path), lineno)

        header = _PACKAGE_RE.fullmatch(line)
        if header:
            if pkg is not None:
                diagnostics.append(
                    Diagnostic(
                        "duplicate-package",
                        f"同一文件只能声明一个包，已有 {pkg.name}",
                        loc,
                        pkg.name,
                    )
                )
            else:
                name = header.group(1)
                pkg = PolicyPackage(name=name, version=int(name.split("@", 1)[1]), path=str(path))
            continue

        if pkg is None:
            diagnostics.append(
                Diagnostic("syntax", "包声明之前出现语句", loc, None)
            )
            continue

        use = _USE_RE.fullmatch(line)
        if use:
            target, alias = use.group(1), use.group(2)
            if alias in pkg.aliases:
                diagnostics.append(
                    Diagnostic(
                        "duplicate-alias",
                        f"别名 {alias} 重复声明",
                        loc,
                        pkg.name,
                    )
                )
            else:
                pkg.aliases[alias] = target
            continue

        fact_bool = _FACT_BOOL_RE.fullmatch(line)
        if fact_bool:
            _declare_fact(pkg, fact_bool.group(1), FactType("bool"), loc, diagnostics)
            continue

        fact_enum = _FACT_ENUM_RE.fullmatch(line)
        if fact_enum:
            values = _enum_values(fact_enum.group(2), loc, diagnostics, pkg.name)
            _declare_fact(pkg, fact_enum.group(1), FactType("enum", values), loc, diagnostics)
            continue

        define = _DEFINE_RE.fullmatch(line)
        if define:
            name, body = define.group(1), define.group(2)
            column = define.start(2) + 1
            if name in pkg.definitions:
                diagnostics.append(
                    Diagnostic("duplicate-definition", f"定义 {name} 重复", loc, pkg.name)
                )
            expression = _parse_expression(body, Location(str(path), lineno, column), diagnostics, pkg.name)
            if expression is not None:
                pkg.definitions[name] = Definition(pkg.name, name, expression, loc)
            continue

        rule = _RULE_RE.fullmatch(line)
        if rule:
            cid, kind, condition_text, result, reason = rule.groups()
            if cid in pkg.rules:
                diagnostics.append(
                    Diagnostic("duplicate-clause", f"条款号 {cid} 重复", loc, pkg.name)
                )
            column = rule.start(3) + 1
            expression = _parse_expression(
                condition_text, Location(str(path), lineno, column), diagnostics, pkg.name
            )
            if expression is not None:
                pkg.rules[cid] = Clause(
                    package=pkg.name,
                    cid=cid,
                    kind=kind,
                    condition=expression,
                    result=result,
                    reason=_unescape(reason),
                    loc=loc,
                )
            continue

        delegate = _DELEGATE_RE.fullmatch(line)
        if delegate:
            target, kind, condition_text = delegate.groups()
            column = delegate.start(3) + 1
            expression = _parse_expression(
                condition_text, Location(str(path), lineno, column), diagnostics, pkg.name
            )
            pkg.delegates.append(
                Delegate(
                    package=pkg.name,
                    target_package=target,
                    kind=kind,
                    condition=expression,
                    loc=loc,
                )
            )
            continue

        override = _OVERRIDE_RE.fullmatch(line)
        if override:
            cid, target_pkg, target_cid = override.groups()
            pkg.overrides.append(
                Override(
                    package=pkg.name,
                    clause_id=cid,
                    target_fullname=f"{target_pkg}.{target_cid}",
                    loc=loc,
                )
            )
            continue

        diagnostics.append(Diagnostic("syntax", f"无法识别的语句：{line}", loc, pkg.name))

    if pkg is None:
        diagnostics.append(
            Diagnostic("syntax", "文件缺少 package 声明", Location(str(path), 1))
        )
    return pkg


def _declare_fact(pkg, name, fact_type, loc, diagnostics):
    if name in pkg.facts:
        diagnostics.append(
            Diagnostic("duplicate-fact", f"事实 {name} 在本包重复声明", loc, pkg.name)
        )
        return
    pkg.facts[name] = fact_type


def _resolve_name(node, pkg, bundle, diagnostics, reported):
    raw = node.raw
    if "." in raw:
        alias, member = raw.split(".", 1)
        target_pkg = pkg.aliases.get(alias)
        if target_pkg is None:
            diagnostics.append(
                Diagnostic(
                    "unknown-alias",
                    f"未声明的包别名 {alias}（引用 {raw}）",
                    node.loc,
                    pkg.name,
                )
            )
            return
        imported = bundle.packages.get(target_pkg)
        if imported is None:
            diagnostics.append(
                Diagnostic(
                    "unknown-package",
                    f"导入的包 {target_pkg} 不存在（引用 {raw}）",
                    node.loc,
                    pkg.name,
                )
            )
            return
        if member not in imported.definitions:
            diagnostics.append(
                Diagnostic(
                    "unknown-name",
                    f"包 {target_pkg} 中没有定义 {member}（引用 {raw}）",
                    node.loc,
                    pkg.name,
                )
            )
            return
        node.target = ("def", target_pkg, member)
        return

    if raw in pkg.definitions:
        node.target = ("def", pkg.name, raw)
        return
    if raw in bundle.fact_types:
        node.target = ("fact", raw)
        return
    key = (pkg.name, raw, node.loc.line, node.loc.column)
    if key in reported:
        return
    reported.add(key)
    diagnostics.append(
        Diagnostic(
            "unknown-name",
            f"未声明的事实或定义 {raw}",
            node.loc,
            pkg.name,
        )
    )


def _resolve_expr(expr, pkg, bundle, diagnostics, reported):
    if expr is None:
        return
    for node in expr.walk():
        if isinstance(node, Name):
            _resolve_name(node, pkg, bundle, diagnostics, reported)


def _infer_type(expr, pkg, bundle, diagnostics, stack, reported_cycles):
    """推断表达式类型。返回 FactType、("literal", value) 或 None。"""
    if expr is None:
        return None
    if isinstance(expr, Literal):
        return ("literal", expr.value)
    if isinstance(expr, Name):
        if expr.target is None:
            return None
        if expr.target[0] == "fact":
            return bundle.fact_types.get(expr.target[1])
        key = (expr.target[1], expr.target[2])
        if key in stack:
            if key not in reported_cycles:
                reported_cycles.add(key)
                definition = bundle.packages.get(key[0])  # type: ignore[union-attr]
                definition = definition.definitions[key[1]] if definition else None
                loc = definition.loc if definition else expr.loc
                diagnostics.append(
                    Diagnostic(
                        "definition-cycle",
                        f"定义循环引用：{key[0]}.{key[1]}",
                        loc,
                        key[0],
                    )
                )
            return None
        definition = bundle.packages[key[0]].definitions[key[1]]
        result = _infer_type(
            definition.expr, bundle.packages[key[0]], bundle, diagnostics, stack | {key}, reported_cycles
        )
        definition.result_type = result
        return result

    if isinstance(expr, Compare):
        left = _infer_type(expr.left, pkg, bundle, diagnostics, stack, reported_cycles)
        right = _infer_type(expr.right, pkg, bundle, diagnostics, stack, reported_cycles)
        if left is None or right is None:
            return FactType("bool")

        def is_literal(t):
            return isinstance(t, tuple) and t[0] == "literal"

        if is_literal(left) and is_literal(right):
            return FactType("bool")
        if is_literal(left) or is_literal(right):
            literal = left if is_literal(left) else right
            other = right if is_literal(left) else left
            if not isinstance(other, FactType) or other.kind != "enum":
                diagnostics.append(
                    Diagnostic(
                        "type-mismatch",
                        f"字面值 {literal[1]!r} 只能与枚举事实比较",
                        expr.loc,
                        pkg.name,
                    )
                )
            elif literal[1] not in other.values:
                diagnostics.append(
                    Diagnostic(
                        "type-mismatch",
                        f"枚举 {other.describe()} 不含取值 {literal[1]!r}",
                        expr.loc,
                        pkg.name,
                    )
                )
            return FactType("bool")
        if isinstance(left, FactType) and isinstance(right, FactType):
            if left.kind != right.kind or (
                left.kind == "enum" and left.values != right.values
            ):
                diagnostics.append(
                    Diagnostic(
                        "type-mismatch",
                        f"比较两侧类型不一致：{left.describe()} 与 {right.describe()}",
                        expr.loc,
                        pkg.name,
                    )
                )
            if left.kind == "bool" and right.kind == "bool":
                return FactType("bool")
            if left.kind == "enum":
                return FactType("bool")
            diagnostics.append(
                Diagnostic("type-mismatch", "布尔事实之间不能用 ==/!=", expr.loc, pkg.name)
            )
        return FactType("bool")

    if isinstance(expr, Not):
        operand = _infer_type(expr.operand, pkg, bundle, diagnostics, stack, reported_cycles)
        if isinstance(operand, FactType) and operand.kind != "bool":
            diagnostics.append(
                Diagnostic(
                    "type-mismatch",
                    f"not 需要布尔表达式，实际为 {operand.describe()}",
                    expr.loc,
                    pkg.name,
                )
            )
        return FactType("bool")

    if isinstance(expr, (And, Or)):
        for side in (expr.left, expr.right):
            operand = _infer_type(side, pkg, bundle, diagnostics, stack, reported_cycles)
            if isinstance(operand, FactType) and operand.kind != "bool":
                diagnostics.append(
                    Diagnostic(
                        "type-mismatch",
                        f"and/or 需要布尔表达式，实际为 {operand.describe()}",
                        expr.loc,
                        pkg.name,
                    )
                )
        return FactType("bool")

    return None


def _require_bool(expr, pkg, bundle, diagnostics, where):
    result = _infer_type(expr, pkg, bundle, diagnostics, set(), set())
    if isinstance(result, FactType) and result.kind != "bool":
        diagnostics.append(
            Diagnostic(
                "type-mismatch",
                f"{where} 需要布尔条件，实际为 {result.describe()}",
                expr.loc,
                pkg.name,
            )
        )


def _build_fact_types(packages, diagnostics):
    fact_types = {}
    for pkg in packages.values():
        for name, fact_type in pkg.facts.items():
            existing = fact_types.get(name)
            if existing is None:
                fact_types[name] = fact_type
            elif existing != fact_type:
                diagnostics.append(
                    Diagnostic(
                        "fact-type-conflict",
                        f"事实 {name} 在各包中类型不一致：{existing.describe()} 与 {fact_type.describe()}",
                        Location(pkg.path, 1),
                        pkg.name,
                    )
                )
                pkg.valid = False
    return fact_types


def _check_definitions(pkg, bundle, diagnostics):
    for definition in pkg.definitions.values():
        _resolve_expr(definition.expr, pkg, bundle, diagnostics, set())
        _infer_type(definition.expr, pkg, bundle, diagnostics, {(pkg.name, definition.name)}, set())


def _check_rules(pkg, bundle, diagnostics):
    for clause in pkg.rules.values():
        _resolve_expr(clause.condition, pkg, bundle, diagnostics, set())
        _require_bool(clause.condition, pkg, bundle, diagnostics, f"条款 {clause.cid} 的 when")


def _joint_truth(bundle, expressions):
    """在一组共享事实取值上联合求值；返回每个组合下的取值元组。

    与运行期使用同一个求值环境（包含跨包定义）。状态空间过大或
    定义无法求值时返回 None，此时不做静态判定。
    """
    names = set()
    for expression in expressions:
        names |= collect_fact_names(expression, bundle)
    plan = _enumerate(names, bundle.fact_types)
    if plan is None:
        return None, []
    _, domains = plan
    definitions = _definitions_map(bundle)
    rows = []
    for combination in itertools.product(*domains):
        assignment = dict(combination)
        env = _EvalEnv(assignment, dict(definitions))
        try:
            rows.append((assignment, tuple(expression.eval(env) for expression in expressions)))
        except (KeyError, RecursionError):
            return None, []
    return rows, []


def _check_declared_conflicts(bundle, diagnostics):
    """同一包内声明本身就互斥的条款：无论具体申请事实如何都会冲突。

    与运行期冲突分开上报：这里只看声明本身（不涉及授权覆盖），
    因此属于包级问题；需要具体事实才相遇的冲突留在申请评估。
    """
    for pkg in bundle.packages.values():
        clauses = list(pkg.rules.values())
        for i in range(len(clauses)):
            for j in range(i + 1, len(clauses)):
                left, right = clauses[i], clauses[j]
                if left.kind != right.kind or left.result == right.result:
                    continue
                if left.condition is None or right.condition is None:
                    continue
                truth, _ = _joint_truth(bundle, [left.condition, right.condition])
                if truth is None:
                    continue
                overlap = any(l is True and r is True for _, (l, r) in truth)
                if not overlap:
                    continue
                equivalent = all(l == r for _, (l, r) in truth)
                if equivalent:
                    message = (
                        f"条款 {left.fullname} 与 {right.fullname} 的适用条件相同，"
                        f"但结论互斥（{left.result} / {right.result}）"
                    )
                else:
                    message = (
                        f"条款 {left.fullname}（{left.result}）与 {right.fullname}"
                        f"（{right.result}）条件可同时成立；具体申请若落在重叠范围内"
                        "将无法签发"
                    )
                diagnostics.append(
                    Diagnostic(
                        "declared-conflict" if equivalent else "latent-conflict",
                        message,
                        right.loc,
                        pkg.name,
                        stage="package",
                        severity="error" if equivalent else "warning",
                    )
                )


def _check_delegates(pkg, bundle, diagnostics):
    for delegate in pkg.delegates:
        if delegate.condition is not None:
            _resolve_expr(delegate.condition, pkg, bundle, diagnostics, set())
            _require_bool(
                delegate.condition,
                pkg,
                bundle,
                diagnostics,
                f"delegate 到 {delegate.target_package} 的条件",
            )


def _check_aliases(pkg, bundle, diagnostics):
    for alias, target in pkg.aliases.items():
        if target not in bundle.packages:
            diagnostics.append(
                Diagnostic(
                    "unknown-package",
                    f"导入的包 {target} 不存在（别名 {alias}）",
                    Location(pkg.path, 1),
                    pkg.name,
                )
            )


def _check_overrides(bundle, diagnostics):
    """授权与可达性检查，全部不依赖具体申请。"""
    for pkg in bundle.packages.values():
        for override in pkg.overrides:
            source = pkg.rules.get(override.clause_id)
            if source is None:
                diagnostics.append(
                    Diagnostic(
                        "unknown-clause",
                        f"覆盖声明引用了不存在的条款 {override.clause_id}",
                        override.loc,
                        pkg.name,
                    )
                )
                continue
            override.source_clause = source
            target_pkg_name = override.target_fullname.split(".", 1)[0]
            target_pkg = bundle.packages.get(target_pkg_name)
            if target_pkg is None:
                diagnostics.append(
                    Diagnostic(
                        "unknown-package",
                        f"被覆盖的包 {target_pkg_name} 不存在",
                        override.loc,
                        pkg.name,
                    )
                )
                source.overrides.append(override)
                continue
            target_cid = override.target_fullname.split(".", 1)[1]
            target = target_pkg.rules.get(target_cid)
            if target is None:
                diagnostics.append(
                    Diagnostic(
                        "unknown-clause",
                        f"被覆盖的条款 {override.target_fullname} 不存在",
                        override.loc,
                        pkg.name,
                    )
                )
                source.overrides.append(override)
                continue
            override.target_clause = target
            source.overrides.append(override)

            if not target_pkg.delegates:
                diagnostics.append(
                    Diagnostic(
                        "override-target-not-authority",
                        f"{target_pkg.name} 没有下放声明，不能被覆盖",
                        override.loc,
                        pkg.name,
                    )
                )
                continue
            if source.kind != target.kind:
                diagnostics.append(
                    Diagnostic(
                        "override-kind-mismatch",
                        f"覆盖条款事项 {source.kind} 与被覆盖条款事项 {target.kind} 不一致",
                        override.loc,
                        pkg.name,
                    )
                )
                continue

            matching = [
                delegate
                for delegate in target_pkg.delegates
                if delegate.target_package == pkg.name and delegate.kind == target.kind
            ]
            override.delegates = matching
            if not matching:
                diagnostics.append(
                    Diagnostic(
                        "override-undelegated",
                        f"{pkg.name} 的条款 {source.cid} 声明覆盖 {target.fullname}，"
                        f"但 {target_pkg.name} 未向 {pkg.name} 下放事项 {target.kind}",
                        override.loc,
                        pkg.name,
                    )
                )
                continue

            if not _override_reachable(bundle, source, target, matching):
                diagnostics.append(
                    Diagnostic(
                        "override-unreachable",
                        f"覆盖声明 {source.fullname} -> {target.fullname} 的授权范围"
                        f"在全部允许事实上都不可达",
                        override.loc,
                        pkg.name,
                    )
                )


def _override_reachable(bundle, source, target, delegates):
    expressions = [source.condition, target.condition] + [d.condition for d in delegates]
    names = set()
    for expression in expressions:
        if expression is None:
            return False
        names |= collect_fact_names(expression, bundle)
    plan = _enumerate(names, bundle.fact_types)
    if plan is None:
        return True  # 状态空间过大时不做静态判定
    _, domains = plan
    definitions = _definitions_map(bundle)
    for combination in itertools.product(*domains):
        assignment = dict(combination)
        env = _EvalEnv(assignment, dict(definitions))
        if all(expression.eval(env) is True for expression in expressions[:-len(delegates)]) and any(
            delegate.condition.eval(env) is True for delegate in delegates
        ):
            return True
    return False


def _enumerate(names, fact_types):
    ordered = sorted(names)
    domains = []
    for name in ordered:
        fact_type = fact_types.get(name)
        if fact_type is None:
            return None
        domains.append([(name, value) for value in fact_type.domain()])
    count = 1
    for domain in domains:
        count *= len(domain)
    if count > ENUMERATION_LIMIT:
        return None
    return ordered, domains


def compile_paths(paths):
    """编译一组规则文件，返回 Bundle。"""
    diagnostics = []
    parsed = []
    for path in paths:
        pkg = _parse_file(path, diagnostics)
        if pkg is not None:
            parsed.append(pkg)

    packages = {}
    for pkg in parsed:
        existing = packages.get(pkg.name)
        if existing is not None:
            diagnostics.append(
                Diagnostic(
                    "duplicate-package",
                    f"包 {pkg.name} 被多个文件声明：{existing.path} 与 {pkg.path}",
                    Location(pkg.path, 1),
                    pkg.name,
                )
            )
            pkg.valid = False
            continue
        packages[pkg.name] = pkg

    bundle = Bundle(packages=packages, diagnostics=diagnostics)
    bundle.fact_types = _build_fact_types(packages, diagnostics)

    for pkg in packages.values():
        _check_aliases(pkg, bundle, diagnostics)

    for pkg in packages.values():
        _check_definitions(pkg, bundle, diagnostics)
        _check_rules(pkg, bundle, diagnostics)
        _check_delegates(pkg, bundle, diagnostics)

    _check_overrides(bundle, diagnostics)
    _check_declared_conflicts(bundle, diagnostics)

    # 同一表达式可能经由多条条款反复推断，去掉重复报告。
    deduped = []
    seen = set()
    for diagnostic in diagnostics:
        key = (
            diagnostic.code,
            diagnostic.stage,
            diagnostic.severity,
            diagnostic.package,
            diagnostic.message,
            str(diagnostic.location) if diagnostic.location else None,
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(diagnostic)
    diagnostics[:] = deduped
    bundle.diagnostics = diagnostics

    # 错误级诊断使声明它的包在编译期检查中失败；警告只提示，
    # 依赖它的包由 Bundle.failed_packages 递归判定。
    for pkg in packages.values():
        pkg.diagnostics = [
            d for d in diagnostics if d.package == pkg.name and d.severity == "error"
        ]
        if pkg.diagnostics:
            pkg.valid = False
    return bundle


def compile_directory(directory):
    directory = Path(directory)
    paths = sorted(str(path) for path in directory.glob("*.rule"))
    return compile_paths(paths)


def is_city_package(bundle, name):
    return name in bundle.packages and bool(bundle.packages[name].delegates)

"""规则条件表达式的词法、语法、求值与静态分析。

三值语义：事实未给出时为 ``None``（未知），不能当作 ``False``。
"""

from __future__ import annotations

import itertools
import re
from dataclasses import dataclass, field

from .errors import Location

UNKNOWN = None

_TOKEN = re.compile(
    r"\s*("
    r"(?P<op>==|!=|:=|->|\(|\)|,)"
    r'|(?P<string>"(?:[^"\\]|\\.)*")'
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)?)"
    r")"
)

_KEYWORDS = {"and", "or", "not"}


class ExprSyntaxError(Exception):
    def __init__(self, message, column):
        super().__init__(message)
        self.message = message
        self.column = column


@dataclass
class Token:
    kind: str  # name | string | op
    value: str
    column: int


def tokenize(text, base_column=1):
    tokens = []
    pos = 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        match = _TOKEN.match(text, pos)
        if not match:
            raise ExprSyntaxError(f"无法识别的字符 {text[pos]!r}", base_column + pos)
        if match.group("op"):
            tokens.append(Token("op", match.group("op"), base_column + match.start()))
        elif match.group("string"):
            raw = match.group("string")[1:-1]
            value = re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), raw)
            tokens.append(Token("string", value, base_column + match.start()))
        else:
            tokens.append(Token("name", match.group("name"), base_column + match.start()))
        pos = match.end()
    return tokens


class Expr:
    loc: Location | None

    def eval(self, env):
        raise NotImplementedError

    def walk(self):
        yield self


@dataclass
class Literal(Expr):
    value: str
    loc: Location | None = None

    def eval(self, env):
        return self.value

    def walk(self):
        yield self


@dataclass
class Name(Expr):
    raw: str
    loc: Location | None = None
    # 编译期解析结果："fact" 或 "def"
    target: tuple | None = None

    def eval(self, env):
        if self.target is None:
            raise RuntimeError(f"未解析的名称 {self.raw}")
        if self.target[0] == "fact":
            return env.fact(self.target[1])
        _, package, name = self.target
        return env.definition(package, name)

    def walk(self):
        yield self


@dataclass
class Compare(Expr):
    op: str
    left: Expr
    right: Expr
    loc: Location | None = None

    def eval(self, env):
        a = self.left.eval(env)
        b = self.right.eval(env)
        if a is UNKNOWN or b is UNKNOWN:
            return UNKNOWN
        return (a == b) if self.op == "==" else (a != b)

    def walk(self):
        yield self
        yield from self.left.walk()
        yield from self.right.walk()


@dataclass
class Not(Expr):
    operand: Expr
    loc: Location | None = None

    def eval(self, env):
        value = self.operand.eval(env)
        return UNKNOWN if value is UNKNOWN else (not value)

    def walk(self):
        yield self
        yield from self.operand.walk()


@dataclass
class And(Expr):
    left: Expr
    right: Expr
    loc: Location | None = None

    def eval(self, env):
        a = self.left.eval(env)
        if a is False:
            return False
        b = self.right.eval(env)
        if b is False:
            return False
        if a is UNKNOWN or b is UNKNOWN:
            return UNKNOWN
        return True

    def walk(self):
        yield self
        yield from self.left.walk()
        yield from self.right.walk()


@dataclass
class Or(Expr):
    left: Expr
    right: Expr
    loc: Location | None = None

    def eval(self, env):
        a = self.left.eval(env)
        if a is True:
            return True
        b = self.right.eval(env)
        if b is True:
            return True
        if a is UNKNOWN or b is UNKNOWN:
            return UNKNOWN
        return False

    def walk(self):
        yield self
        yield from self.left.walk()
        yield from self.right.walk()


class _Parser:
    def __init__(self, text, loc):
        self.file = loc.file if loc else "<expression>"
        self.line = loc.line if loc else 0
        self.base_column = loc.column if loc else 1
        self.tokens = tokenize(text, self.base_column)
        self.pos = 0
        self.text = text

    def error(self, message, token=None):
        column = token.column if token else self.base_column
        raise ExprSyntaxError(message, column)

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        if token is None:
            self.error("表达式意外结束")
        self.pos += 1
        return token

    def expect_op(self, value):
        token = self.take()
        if token.kind != "op" or token.value != value:
            self.error(f"应为 {value!r}，实际为 {token.value!r}", token)
        return token

    @staticmethod
    def is_keyword(token, keyword):
        return token is not None and token.kind == "name" and token.value == keyword

    def parse(self):
        expr = self.parse_or()
        if self.peek() is not None:
            self.error(f"多余的内容 {self.peek().value!r}", self.peek())
        return expr

    def parse_or(self):
        expr = self.parse_and()
        while self.is_keyword(self.peek(), "or"):
            token = self.take()
            right = self.parse_and()
            expr = Or(expr, right, Location(self.file, self.line, token.column))
        return expr

    def parse_and(self):
        expr = self.parse_not()
        while self.is_keyword(self.peek(), "and"):
            token = self.take()
            right = self.parse_not()
            expr = And(expr, right, Location(self.file, self.line, token.column))
        return expr

    def parse_not(self):
        if self.is_keyword(self.peek(), "not"):
            token = self.take()
            return Not(self.parse_not(), Location(self.file, self.line, token.column))
        return self.parse_compare()

    def parse_compare(self):
        left = self.parse_atom()
        token = self.peek()
        if token is not None and token.kind == "op" and token.value in ("==", "!="):
            self.take()
            right = self.parse_atom()
            return Compare(token.value, left, right, Location(self.file, self.line, token.column))
        return left

    def parse_atom(self):
        token = self.take()
        if token.kind == "op" and token.value == "(":
            expr = self.parse_or()
            self.expect_op(")")
            return expr
        if token.kind == "string":
            return Literal(token.value, Location(self.file, self.line, token.column))
        if token.kind == "name":
            if token.value in _KEYWORDS:
                self.error(f"此处不能使用关键字 {token.value!r}", token)
            return Name(token.value, Location(self.file, self.line, token.column))
        self.error(f"此处不能使用 {token.value!r}", token)


def parse_condition(text, loc):
    """解析条件文本，返回 AST；语法错误以 Diagnostic 上报由调用方处理。"""
    return _Parser(text, loc).parse()


# ---------------------------------------------------------------------------
# 静态分析辅助
# ---------------------------------------------------------------------------

def expr_fact_names(expr):
    for node in expr.walk():
        if isinstance(node, Name) and node.target and node.target[0] == "fact":
            yield node.target[1]


def expr_definition_refs(expr):
    for node in expr.walk():
        if isinstance(node, Name) and node.target and node.target[0] == "def":
            yield node.target[1], node.target[2]


@dataclass
class FactType:
    kind: str  # "bool" | "enum"
    values: tuple = ()

    def describe(self):
        return "bool" if self.kind == "bool" else "enum(" + ", ".join(self.values) + ")"

    def domain(self):
        return (False, True) if self.kind == "bool" else self.values


def type_of_literal(literal):
    return ("literal", literal.value)


@dataclass
class TruthTable:
    assignments: list = field(default_factory=list)  # [(assignment_dict, bool|None)]

    @property
    def satisfiable(self):
        return any(v is True for _, v in self.assignments)

    @property
    def always_false(self):
        return all(v is False for _, v in self.assignments)

    @property
    def always_true(self):
        return all(v is True for _, v in self.assignments)


ENUMERATION_LIMIT = 200000


def enumerate_assignments(types, fact_names):
    names = sorted(set(fact_names))
    domains = []
    for name in names:
        fact_type = types.get(name)
        if fact_type is None:
            return None
        domains.append([(name, value) for value in fact_type.domain()])
    count = 1
    for domain in domains:
        count *= len(domain)
    if count > ENUMERATION_LIMIT:
        return None
    return names, domains, count


def build_truth_table(expr, types, extra_names=()):
    names = set(expr_fact_names(expr)) | set(extra_names)
    plan = enumerate_assignments(types, names)
    if plan is None:
        return None
    names, domains, _ = plan
    rows = []
    for combination in itertools.product(*domains):
        assignment = dict(combination)
        env = StaticEnv(assignment)
        rows.append((assignment, expr.eval(env)))
    return TruthTable(rows)


def conditions_equivalent(expr_a, expr_b, types):
    names = set(expr_fact_names(expr_a)) | set(expr_fact_names(expr_b))
    plan = enumerate_assignments(types, names)
    if plan is None:
        return False
    _, domains, _ = plan
    for combination in itertools.product(*domains):
        assignment = dict(combination)
        env = StaticEnv(assignment)
        if expr_a.eval(env) != expr_b.eval(env):
            return False
    return True


def conditions_overlap(expr_a, expr_b, types):
    names = set(expr_fact_names(expr_a)) | set(expr_fact_names(expr_b))
    plan = enumerate_assignments(types, names)
    if plan is None:
        return None
    _, domains, _ = plan
    for combination in itertools.product(*domains):
        assignment = dict(combination)
        env = StaticEnv(assignment)
        if expr_a.eval(env) is True and expr_b.eval(env) is True:
            return True
    return False


class StaticEnv:
    """仅含事实取值的环境；编译期静态分析不展开外部定义，调用方先把定义内联。"""

    def __init__(self, facts, definitions=None):
        self._facts = facts
        self._definitions = definitions or {}

    def fact(self, name):
        return self._facts.get(name, UNKNOWN)

    def definition(self, package, name):
        return self._definitions[(package, name)]

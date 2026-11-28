"""编译期与运行期的诊断对象。"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Location:
    file: str
    line: int
    column: int = 1

    def __str__(self):
        return f"{self.file}:{self.line}:{self.column}"


@dataclass
class Diagnostic:
    code: str
    message: str
    location: Location | None = None
    package: str | None = None
    # "package": 不依赖具体申请事实的静态问题
    # "application": 只有具体事实才暴露的问题
    stage: str = "package"
    # "error": 使声明包不可用；"warning": 需要关注但不阻断编译
    severity: str = "error"

    def __str__(self):
        parts = [f"[{self.stage}/{self.severity}/{self.code}]", self.message]
        if self.package:
            parts.append(f"({self.package})")
        if self.location:
            parts.append(f"@ {self.location}")
        return " ".join(parts)


class CompileError(Exception):
    def __init__(self, diagnostics):
        self.diagnostics = list(diagnostics)
        super().__init__("; ".join(str(d) for d in self.diagnostics))


class EvaluationError(Exception):
    def __init__(self, diagnostics):
        self.diagnostics = list(diagnostics)
        super().__init__("; ".join(str(d) for d in self.diagnostics))

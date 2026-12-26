from __future__ import annotations

import json
import sys
import traceback
from dataclasses import dataclass, field
from typing import Any, Iterable, Protocol

PARTIAL_MARKERS = (
    "partial",
    "未验证",
    "未能验证",
    "未通过验证",
    "未通过程序验证",
    "未确证",
    "未能确证",
    "无法确证",
    "无法确认",
    "无法确定",
    "无法验证",
    "证据不足",
    "资料不足",
    "信息不足",
    "不确定",
    "unverified",
    "not verified",
    "uncertain",
    "insufficient evidence",
    "cannot confirm",
    "cannot verify",
    "unable to confirm",
    "unable to verify",
    "部分完成",
    "未确认",
    "尚未确认",
    "未能确定",
    "待验证",
    "部分解",
    "未得出",
)

FINISH_STATUSES = ("exact", "partial")


def normalize_finish_status(value: Any) -> str | None:
    """Return the prose-independent finish status, or None when unspecified."""
    if value is None:
        return None
    status = str(value).strip().lower()
    return status if status in FINISH_STATUSES else None


def is_partial_answer(answer: str, status: Any = None) -> bool:
    """Prefer the explicit finish status; use text markers only as a fallback."""
    normalized = normalize_finish_status(status)
    if normalized == "partial":
        return True
    if normalized == "exact":
        return False
    lowered = (answer or "").lower()
    return any(marker.lower() in lowered for marker in PARTIAL_MARKERS)


@dataclass(frozen=True)
class EvidenceRecord:
    """One actually-executed tool call, in chronological order."""

    evidence_id: str
    step: int
    call_id: str
    tool: str
    arguments: dict[str, Any]
    result: str
    ok: bool = True


class EvidenceLedger:
    """In-process record of real tool observations for the current run.

    This is deliberately a per-run ledger, not a durable session store: an
    answer may only cite evidence produced during this task.
    """

    def __init__(self) -> None:
        self._records: list[EvidenceRecord] = []

    def record(
        self,
        *,
        step: int,
        call_id: str,
        tool: str,
        arguments: Any,
        result: Any,
        ok: bool = True,
    ) -> EvidenceRecord:
        args = arguments if isinstance(arguments, dict) else {"value": arguments}
        record = EvidenceRecord(
            evidence_id=f"E{len(self._records) + 1}",
            step=int(step),
            call_id=str(call_id),
            tool=str(tool),
            arguments=dict(args),
            result=str(result),
            ok=bool(ok),
        )
        self._records.append(record)
        return record

    @property
    def records(self) -> tuple[EvidenceRecord, ...]:
        return tuple(self._records)

    def records_for(self, tool: str) -> list[EvidenceRecord]:
        return [record for record in self._records if record.tool == tool]

    def latest(self, tool: str) -> EvidenceRecord | None:
        for record in reversed(self._records):
            if record.tool == tool:
                return record
        return None

    def latest_json(self, tool: str) -> dict[str, Any] | None:
        for record in reversed(self._records):
            if record.tool != tool or not record.ok:
                continue
            try:
                payload = json.loads(record.result)
            except (TypeError, ValueError):
                continue
            if isinstance(payload, dict):
                return payload
        return None

    def skill_loaded(self, name: str) -> bool:
        for record in self._records:
            if record.tool != "load_skill" or not record.ok:
                continue
            if str(record.arguments.get("name") or "").strip() == name:
                return True
        return False


@dataclass(frozen=True)
class VerificationContext:
    prompt: str
    answer: str
    outputs: tuple[Any, ...]
    ledger: EvidenceLedger
    workspace: Any = None
    status: str | None = None


@dataclass(frozen=True)
class VerifierResult:
    verifier: str
    status: str  # passed | partial | blocked | verifier_error
    reasons: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def blocking(self) -> bool:
        return self.status == "blocked"


@dataclass(frozen=True)
class GateReport:
    results: tuple[VerifierResult, ...]
    explicit_status: str | None = None

    @property
    def active(self) -> bool:
        return bool(self.results)

    @property
    def passed(self) -> bool:
        return not any(result.blocking for result in self.results)

    @property
    def partial(self) -> bool:
        # An explicit finish(status="partial") is a statement about the answer
        # itself, not a per-verifier outcome.  It must remain partial even when
        # no domain verifier applies (or every applicable verifier passes).
        return self.explicit_status == "partial" or any(
            result.status == "partial" for result in self.results
        )

    @property
    def allow_commitment_review(self) -> bool:
        # A verifier that could only establish a partial answer must not be
        # rewritten into an unverified, confident answer by a second LLM call.
        return self.passed and not self.partial

    @property
    def failure_text(self) -> str:
        lines: list[str] = []
        for result in self.results:
            if not result.blocking:
                continue
            reason = "；".join(result.reasons) or "未提供具体原因"
            lines.append(f"{result.verifier}: {reason}")
        return "\n".join(lines)

    @property
    def summary(self) -> str:
        if not self.results:
            return "无适用验收器"
        return "；".join(
            f"{result.verifier}={result.status}"
            for result in self.results
        )


class CompletionVerifier(Protocol):
    name: str

    def applies(self, context: VerificationContext) -> bool: ...

    def verify(self, context: VerificationContext) -> VerifierResult: ...


class VerifierRegistry:
    """Ordered registry of domain verifiers evaluated at finish time."""

    def __init__(self, verifiers: Iterable[CompletionVerifier] = ()) -> None:
        self._verifiers: list[CompletionVerifier] = []
        for verifier in verifiers:
            self.register(verifier)

    def register(self, verifier: CompletionVerifier) -> None:
        name = getattr(verifier, "name", "")
        if not isinstance(name, str) or not name:
            raise ValueError("verifier 必须有非空 name")
        if any(item.name == name for item in self._verifiers):
            raise ValueError(f"verifier 名称重复: {name}")
        self._verifiers.append(verifier)

    def names(self) -> tuple[str, ...]:
        return tuple(item.name for item in self._verifiers)

    def applicable(self, context: VerificationContext) -> tuple[str, ...]:
        names: list[str] = []
        for verifier in self._verifiers:
            try:
                if verifier.applies(context):
                    names.append(verifier.name)
            except Exception:
                # A broken verifier's applicability failure is handled during
                # verify(); this helper is only for diagnostics.
                names.append(verifier.name)
        return tuple(names)

    def verify(self, context: VerificationContext) -> GateReport:
        results: list[VerifierResult] = []
        for verifier in self._verifiers:
            name = getattr(verifier, "name", type(verifier).__name__)
            try:
                if not verifier.applies(context):
                    continue
            except Exception as exc:
                self._log_internal_error("适用性检查", name, exc)
                results.append(
                    VerifierResult(
                        name,
                        "verifier_error",
                        (f"验收器适用性检查异常: {type(exc).__name__}: {exc}",),
                    )
                )
                continue
            try:
                result = verifier.verify(context)
            except Exception as exc:
                self._log_internal_error("执行", name, exc)
                results.append(
                    VerifierResult(
                        name,
                        "verifier_error",
                        (f"验收器执行异常: {type(exc).__name__}: {exc}",),
                    )
                )
                continue
            if not isinstance(result, VerifierResult):
                self._log_internal_error(
                    "返回类型",
                    name,
                    TypeError(f"返回类型无效: {type(result).__name__}"),
                )
                results.append(
                    VerifierResult(
                        name,
                        "verifier_error",
                        ("验收器返回类型无效",),
                    )
                )
                continue
            if result.status not in {"passed", "partial", "blocked", "verifier_error"}:
                self._log_internal_error(
                    "返回状态",
                    name,
                    ValueError(f"未知状态: {result.status}"),
                )
                results.append(
                    VerifierResult(
                        name,
                        "verifier_error",
                        (f"验收器返回未知状态: {result.status}",),
                    )
                )
                continue
            if result.verifier != name:
                result = VerifierResult(
                    name,
                    result.status,
                    result.reasons,
                    result.details,
                )
            results.append(result)
        return GateReport(
            tuple(results),
            explicit_status=normalize_finish_status(context.status),
        )

    @staticmethod
    def _log_internal_error(phase: str, name: str, exc: BaseException) -> None:
        print(
            f"[验收器内部异常] {name} {phase}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        traceback.print_exc(file=sys.stderr)


class CompletionGate:
    """Final completion invariant shared by every finish path."""

    def __init__(self, registry: VerifierRegistry | None = None) -> None:
        self.registry = registry or default_verifier_registry()

    def check(
        self,
        *,
        prompt: str,
        answer: str,
        outputs: Iterable[Any],
        ledger: EvidenceLedger,
        workspace: Any = None,
        status: Any = None,
    ) -> GateReport:
        context = VerificationContext(
            prompt=str(prompt or ""),
            answer=str(answer or ""),
            outputs=tuple(outputs or ()),
            ledger=ledger,
            workspace=workspace,
            status=normalize_finish_status(status),
        )
        return self.registry.verify(context)


def default_verifier_registry() -> VerifierRegistry:
    """Wire the built-in domain verifiers in deterministic order."""
    from .crypto_verifier import CryptoProofVerifier
    from .output_verifier import OutputVerifier
    from .research_verifier import ResearchConflictVerifier

    return VerifierRegistry(
        [
            CryptoProofVerifier(),
            ResearchConflictVerifier(),
            OutputVerifier(),
        ]
    )


__all__ = [
    "CompletionGate",
    "CompletionVerifier",
    "EvidenceLedger",
    "EvidenceRecord",
    "FINISH_STATUSES",
    "GateReport",
    "PARTIAL_MARKERS",
    "VerificationContext",
    "VerifierRegistry",
    "VerifierResult",
    "default_verifier_registry",
    "is_partial_answer",
    "normalize_finish_status",
]

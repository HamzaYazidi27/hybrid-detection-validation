"""Scenario / cleanup / sweep execution abstraction.

Three backends share one request/result shape:
- DryRunExecutor: never touches the host, only returns the rendered plan.
- FakeExecutor: scripted backend for tests (no process is ever spawned).
- SubprocessExecutor: real backend that runs an argv list without a shell and confines
  scripts to scenarios/scripts/ under the repository root.

Every result captures UTC start/end timestamps and an exit code. Arguments stored in a
result are redacted for sensitive inputs; the real values only live in the in-memory request.
"""

from __future__ import annotations

import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Protocol

from .content import ScenarioDoc, parse_duration

PLACEHOLDER_RE = re.compile(r"\{([a-z][a-z0-9_]*)\}")
MAX_OUTPUT_CHARS = 16_000
MAX_TIMEOUT = timedelta(hours=4)
SUPPORTED_EXECUTORS = {"powershell", "python"}
SAFE_PATH_PART_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


class ExecutionError(RuntimeError):
    """Invalid execution request (missing input, unsafe script path, unsupported type)."""


@dataclass(frozen=True)
class Clock(Protocol):
    def now(self) -> datetime: ...
    def sleep(self, seconds: float) -> None: ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)


@dataclass(frozen=True)
class ExecutionRequest:
    phase: str
    executor_type: str
    script: str
    arguments: tuple[str, ...]
    redacted_arguments: tuple[str, ...]
    timeout: timedelta
    elevation_required: bool = False
    run_id: str = ""
    run_marker: str = ""
    dry_run: bool = False


@dataclass(frozen=True)
class ExecutionResult:
    phase: str
    executor_type: str
    script: str
    arguments: tuple[str, ...]
    redacted_arguments: tuple[str, ...]
    started_at: datetime
    finished_at: datetime
    exit_code: int | None
    status: str  # success | failed | timeout | error | dry_run
    error: str | None = None
    stdout: str = ""
    stderr: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class Executor(Protocol):
    def execute(self, request: ExecutionRequest) -> ExecutionResult: ...


def _require_clock(clock: Clock | None) -> Clock:
    return clock or SystemClock()


def render_arguments(
    scenario: ScenarioDoc,
    values: dict[str, Any],
    *,
    template_arguments: list[Any] | tuple[Any, ...],
    run_id: str,
    run_marker: str,
    redact_sensitive: bool = True,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Render `{input}`, `{run_id}` and `{run_marker}` placeholders.

    Returns (real_arguments, redacted_arguments). Sensitive input values are replaced by
    [REDACTED] in the second tuple; unknown placeholders or missing inputs fail closed.
    """
    inputs_def = scenario.data.get("inputs") or {}
    sensitive = {
        name for name, spec in inputs_def.items() if isinstance(spec, dict) and spec.get("sensitive") is True
    }
    missing = []
    for name, spec in inputs_def.items():
        if name not in values and isinstance(spec, dict) and "default" not in spec:
            missing.append(name)
    if missing:
        raise ExecutionError(f"missing required input(s): {', '.join(sorted(missing))}")

    merged: dict[str, str] = {}
    for name, spec in inputs_def.items():
        if name in values:
            value = values[name]
        elif isinstance(spec, dict) and "default" in spec:
            value = spec["default"]
        else:
            continue
        if isinstance(value, (dict, list, tuple, set)):
            raise ExecutionError(f"input '{name}' must be a scalar")
        text = str(value)
        if "\x00" in text:
            raise ExecutionError(f"input '{name}' contains a NUL byte")
        merged[name] = text
    for name in values:
        if name not in inputs_def:
            raise ExecutionError(f"unknown input '{name}' for {scenario.id}")
    merged["run_id"] = run_id
    merged["run_marker"] = run_marker

    real: list[str] = []
    redacted: list[str] = []
    for raw in template_arguments:
        if not isinstance(raw, str):
            raise ExecutionError("executor arguments must be strings")
        if "\x00" in raw:
            raise ExecutionError("executor argument contains a NUL byte")

        def _replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in merged:
                raise ExecutionError(f"unresolved placeholder '{{{name}}}' in {scenario.id}")
            return merged[name]

        rendered = PLACEHOLDER_RE.sub(_replace, raw)

        def _redact(match: re.Match[str]) -> str:
            name = match.group(1)
            if redact_sensitive and name in sensitive:
                return "[REDACTED]"
            if name not in merged:
                raise ExecutionError(f"unresolved placeholder '{{{name}}}' in {scenario.id}")
            return merged[name]

        redacted.append(PLACEHOLDER_RE.sub(_redact, raw))
        real.append(rendered)
    return tuple(real), tuple(redacted)


def build_execution_request(
    scenario: ScenarioDoc,
    executor_spec: dict[str, Any],
    values: dict[str, Any],
    *,
    phase: str,
    run_id: str,
    run_marker: str,
    dry_run: bool = False,
) -> ExecutionRequest:
    executor_type = str(executor_spec.get("type", ""))
    if executor_type not in SUPPORTED_EXECUTORS:
        raise ExecutionError(f"unsupported executor type '{executor_type}'")
    script = executor_spec.get("script")
    if not isinstance(script, str) or not script:
        raise ExecutionError("executor script is missing")
    timeout = parse_duration(str(executor_spec.get("timeout", "PT5M")))
    if timeout <= timedelta(0) or timeout > MAX_TIMEOUT:
        raise ExecutionError(f"executor timeout out of bounds: {timeout}")
    real, redacted = render_arguments(
        scenario,
        values,
        template_arguments=executor_spec.get("arguments") or [],
        run_id=run_id,
        run_marker=run_marker,
    )
    return ExecutionRequest(
        phase=phase,
        executor_type=executor_type,
        script=script,
        arguments=real,
        redacted_arguments=redacted,
        timeout=timeout,
        elevation_required=bool(executor_spec.get("elevation_required") is True),
        run_id=run_id,
        run_marker=run_marker,
        dry_run=dry_run,
    )


def validate_script_path(script: str, root: Path) -> Path:
    if not isinstance(script, str) or not script.strip():
        raise ExecutionError("script path is empty")
    if script.startswith(("/", "\\")) or "\\" in script:
        raise ExecutionError(f"script must be a relative POSIX path: {script!r}")
    parts = script.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ExecutionError(f"script path traversal is not allowed: {script!r}")
    if any(not SAFE_PATH_PART_RE.match(part) for part in parts):
        raise ExecutionError(f"script path contains unsafe characters: {script!r}")
    if len(parts) < 3 or parts[0] != "scenarios" or parts[1] != "scripts":
        raise ExecutionError(f"script must live under scenarios/scripts/: {script!r}")
    root_resolved = Path(root).resolve()
    candidate = (root_resolved / script).resolve()
    allowed_root = (root_resolved / "scenarios" / "scripts").resolve()
    if allowed_root not in candidate.parents and candidate != allowed_root:
        raise ExecutionError(f"script escapes scenarios/scripts/: {script!r}")
    return candidate


def _truncate(text: str) -> str:
    if len(text) <= MAX_OUTPUT_CHARS:
        return text
    return text[:MAX_OUTPUT_CHARS] + f"\n...[truncated {len(text) - MAX_OUTPUT_CHARS} chars]"


class DryRunExecutor:
    """Default backend: never executes anything, returns the planned request."""

    def __init__(self, clock: Clock | None = None) -> None:
        self.clock = _require_clock(clock)

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        now = self.clock.now()
        return ExecutionResult(
            phase=request.phase,
            executor_type=request.executor_type,
            script=request.script,
            arguments=request.redacted_arguments,
            redacted_arguments=request.redacted_arguments,
            started_at=now,
            finished_at=now,
            exit_code=None,
            status="dry_run",
            metadata={"would_execute": True, "dry_run": True},
        )


@dataclass
class FakeResponse:
    exit_code: int | None = 0
    status: str | None = None
    stdout: str = ""
    stderr: str = ""
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    advance_seconds: float = 0.0


class FakeExecutor:
    """Scripted backend for tests; records every request and never spawns a process."""

    def __init__(
        self,
        *,
        responses: dict[str, FakeResponse] | None = None,
        queue: list[FakeResponse] | None = None,
        handler: Callable[[ExecutionRequest], FakeResponse] | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.responses = dict(responses or {})
        self.queue = list(queue or [])
        self.handler = handler
        self.clock = _require_clock(clock)
        self.calls: list[ExecutionRequest] = []

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.calls.append(request)
        if self.handler is not None:
            response = self.handler(request)
        elif self.queue:
            response = self.queue.pop(0)
        elif request.script in self.responses:
            response = self.responses[request.script]
        elif request.phase in self.responses:
            response = self.responses[request.phase]
        else:
            response = FakeResponse()
        started = self.clock.now()
        if response.advance_seconds:
            self.clock.sleep(response.advance_seconds)
        finished = self.clock.now()
        status = response.status
        if status is None:
            status = "success" if response.exit_code == 0 else ("failed" if response.exit_code is not None else "error")
        return ExecutionResult(
            phase=request.phase,
            executor_type=request.executor_type,
            script=request.script,
            arguments=request.redacted_arguments,
            redacted_arguments=request.redacted_arguments,
            started_at=started,
            finished_at=finished,
            exit_code=response.exit_code,
            status=status,
            error=response.error,
            stdout=_truncate(response.stdout),
            stderr=_truncate(response.stderr),
            metadata=dict(response.metadata),
        )


class SubprocessExecutor:
    """Real backend: argv list, no shell, script confined to scenarios/scripts/."""

    def __init__(self, root: Path, clock: Clock | None = None, *, enforce_elevation: bool = True) -> None:
        self.root = Path(root)
        self.clock = _require_clock(clock)
        self.enforce_elevation = enforce_elevation

    def build_command(self, request: ExecutionRequest) -> list[str]:
        script_path = validate_script_path(request.script, self.root)
        if not script_path.is_file():
            raise ExecutionError(f"scenario script does not exist: {request.script}")
        if request.executor_type == "powershell":
            binary = "powershell.exe" if sys.platform == "win32" else "pwsh"
        elif request.executor_type == "python":
            binary = sys.executable
        else:
            raise ExecutionError(f"unsupported executor type '{request.executor_type}'")
        command = [binary, "-NoProfile", "-NonInteractive", "-File", str(script_path)] if request.executor_type == "powershell" else [binary, str(script_path)]
        command.extend(request.arguments)
        if request.dry_run:
            command.append("-WhatIf" if request.executor_type == "powershell" else "--dry-run")
        return command

    def _elevated(self) -> bool:
        if sys.platform == "win32":
            try:
                import ctypes

                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            except Exception:  # noqa: BLE001
                return False
        import os

        return os.geteuid() == 0 if hasattr(os, "geteuid") else False

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        started = self.clock.now()
        try:
            if self.enforce_elevation and request.elevation_required and not self._elevated():
                raise ExecutionError("elevation is required but the runner is not elevated")
            command = self.build_command(request)
        except ExecutionError as exc:
            finished = self.clock.now()
            return ExecutionResult(
                phase=request.phase,
                executor_type=request.executor_type,
                script=request.script,
                arguments=request.redacted_arguments,
                redacted_arguments=request.redacted_arguments,
                started_at=started,
                finished_at=finished,
                exit_code=None,
                status="error",
                error=str(exc),
            )
        try:
            completed = subprocess.run(
                command,
                shell=False,
                capture_output=True,
                text=True,
                timeout=request.timeout.total_seconds(),
                cwd=str(self.root),
                check=False,
            )
            finished = self.clock.now()
            status = "success" if completed.returncode == 0 else "failed"
            return ExecutionResult(
                phase=request.phase,
                executor_type=request.executor_type,
                script=request.script,
                arguments=request.redacted_arguments,
                redacted_arguments=request.redacted_arguments,
                started_at=started,
                finished_at=finished,
                exit_code=completed.returncode,
                status=status,
                stdout=_truncate(completed.stdout or ""),
                stderr=_truncate(completed.stderr or ""),
            )
        except subprocess.TimeoutExpired as exc:
            finished = self.clock.now()
            return ExecutionResult(
                phase=request.phase,
                executor_type=request.executor_type,
                script=request.script,
                arguments=request.redacted_arguments,
                redacted_arguments=request.redacted_arguments,
                started_at=started,
                finished_at=finished,
                exit_code=None,
                status="timeout",
                error=f"timeout after {request.timeout.total_seconds():.0f}s",
                stdout=_truncate((exc.stdout or "") if isinstance(exc.stdout, str) else ""),
                stderr=_truncate((exc.stderr or "") if isinstance(exc.stderr, str) else ""),
            )
        except OSError as exc:
            finished = self.clock.now()
            return ExecutionResult(
                phase=request.phase,
                executor_type=request.executor_type,
                script=request.script,
                arguments=request.redacted_arguments,
                redacted_arguments=request.redacted_arguments,
                started_at=started,
                finished_at=finished,
                exit_code=None,
                status="error",
                error=f"{type(exc).__name__}: {exc}",
            )

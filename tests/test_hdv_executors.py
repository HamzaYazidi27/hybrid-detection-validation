from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from hdv.executors import (
    DryRunExecutor,
    ExecutionError,
    ExecutionRequest,
    FakeExecutor,
    FakeResponse,
    SubprocessExecutor,
    build_execution_request,
    render_arguments,
    validate_script_path,
)

from hdv_support import FakeClock, build_catalog


def _scenario():
    catalog = build_catalog("SCN-AD-003")
    scenario, _ = catalog.pairs_for("SCN-AD-003")[0]
    return scenario


def test_render_arguments_placeholders_and_sensitive_redaction():
    scenario = _scenario()
    scenario.data["inputs"]["member_sam"]["sensitive"] = True
    real, redacted = render_arguments(
        scenario,
        {"group_name": "HDV-Groupe-Surveille", "member_sam": "svc-secret"},
        template_arguments=["-Group", "{group_name}", "-Member", "{member_sam}", "-Marker", "{run_marker}"],
        run_id="run-1",
        run_marker="HDV-run-1",
    )
    assert real == ("-Group", "HDV-Groupe-Surveille", "-Member", "svc-secret", "-Marker", "HDV-run-1")
    assert redacted == ("-Group", "HDV-Groupe-Surveille", "-Member", "[REDACTED]", "-Marker", "HDV-run-1")
    assert "svc-secret" not in " ".join(redacted)


def test_render_arguments_fails_closed_on_missing_or_unknown_or_unsafe():
    scenario = _scenario()
    with pytest.raises(ExecutionError, match="missing required input"):
        render_arguments(
            scenario, {"group_name": "g"}, template_arguments=["{group_name}", "{member_sam}"], run_id="r", run_marker="HDV-r"
        )
    with pytest.raises(ExecutionError, match="unknown input"):
        render_arguments(
            scenario,
            {"group_name": "g", "member_sam": "m", "extra": "x"},
            template_arguments=["{group_name}"],
            run_id="r",
            run_marker="HDV-r",
        )
    with pytest.raises(ExecutionError, match="unresolved placeholder"):
        render_arguments(
            scenario,
            {"group_name": "g", "member_sam": "m"},
            template_arguments=["{nope}"],
            run_id="r",
            run_marker="HDV-r",
        )
    with pytest.raises(ExecutionError, match="NUL"):
        render_arguments(
            scenario,
            {"group_name": "g", "member_sam": "m\x00"},
            template_arguments=["{member_sam}"],
            run_id="r",
            run_marker="HDV-r",
        )


@pytest.mark.parametrize(
    "script",
    [
        "/etc/passwd",
        "scenarios/scripts/../../escape.ps1",
        "scenarios/../secret.ps1",
        "other/scripts/ad/x.ps1",
        "scenarios/scripts/ad/evil;rm.ps1",
        "scenarios/scripts/ad/evil script.ps1",
        "",
    ],
)
def test_validate_script_path_rejects_unsafe(script, tmp_path):
    with pytest.raises(ExecutionError):
        validate_script_path(script, tmp_path)


def test_validate_script_path_accepts_confined(tmp_path):
    script_dir = tmp_path / "scenarios" / "scripts" / "ad"
    script_dir.mkdir(parents=True)
    target = script_dir / "Invoke-Test.ps1"
    target.write_text("Write-Output ok", encoding="utf-8")
    path = validate_script_path("scenarios/scripts/ad/Invoke-Test.ps1", tmp_path)
    assert path == target.resolve()


def test_dry_run_executor_never_executes():
    clock = FakeClock()
    request = ExecutionRequest(
        phase="scenario",
        executor_type="powershell",
        script="scenarios/scripts/ad/Test.ps1",
        arguments=("a",),
        redacted_arguments=("a",),
        timeout=timedelta(minutes=1),
        run_id="r",
        run_marker="HDV-r",
    )
    result = DryRunExecutor(clock).execute(request)
    assert result.status == "dry_run"
    assert result.exit_code is None
    assert result.started_at == result.finished_at == clock.now()
    assert result.metadata["would_execute"] is True


def test_fake_executor_queue_and_timestamps():
    clock = FakeClock()
    backend = FakeExecutor(
        queue=[
            FakeResponse(exit_code=0, stdout="ok", advance_seconds=3),
            FakeResponse(exit_code=1, stderr="bad", advance_seconds=2),
        ],
        clock=clock,
    )
    request = ExecutionRequest(
        phase="scenario",
        executor_type="powershell",
        script="scenarios/scripts/ad/Test.ps1",
        arguments=("real-secret",),
        redacted_arguments=("[REDACTED]",),
        timeout=timedelta(minutes=1),
        run_id="r",
        run_marker="HDV-r",
    )
    first = backend.execute(request)
    second = backend.execute(request)
    assert first.status == "success" and first.exit_code == 0
    assert first.arguments == ("[REDACTED]",)
    assert (first.finished_at - first.started_at).total_seconds() == 3
    assert second.status == "failed" and second.exit_code == 1
    assert len(backend.calls) == 2


def test_subprocess_executor_non_dry_run_rejects_missing_script(tmp_path):
    clock = FakeClock()
    executor = SubprocessExecutor(tmp_path, clock)
    request = ExecutionRequest(
        phase="scenario",
        executor_type="powershell",
        script="scenarios/scripts/ad/Missing.ps1",
        arguments=(),
        redacted_arguments=(),
        timeout=timedelta(minutes=1),
        run_id="r",
        run_marker="HDV-r",
    )
    result = executor.execute(request)
    assert result.status == "error"
    assert "does not exist" in (result.error or "")
    # dry_run requests are also rejected when the script is missing (fail closed)
    dry = executor.execute(ExecutionRequest(**{**request.__dict__, "dry_run": True}))
    assert dry.status == "error"


def test_subprocess_build_command_is_argv_without_shell_and_whatif(tmp_path):
    script_dir = tmp_path / "scenarios" / "scripts" / "ad"
    script_dir.mkdir(parents=True)
    script = script_dir / "Invoke-Test.ps1"
    script.write_text("Write-Output ok", encoding="utf-8")
    executor = SubprocessExecutor(tmp_path, FakeClock())
    request = ExecutionRequest(
        phase="sweep",
        executor_type="powershell",
        script="scenarios/scripts/ad/Invoke-Test.ps1",
        arguments=("-Name", "a b;$(evil)"),
        redacted_arguments=("-Name", "a b;$(evil)"),
        timeout=timedelta(minutes=1),
        dry_run=True,
        run_id="sweep",
        run_marker="HDV-sweep",
    )
    command = executor.build_command(request)
    assert isinstance(command, list)
    assert command[-1] == "-WhatIf"
    assert "a b;$(evil)" in command


def test_build_request_unsupported_type():
    scenario = _scenario()
    with pytest.raises(ExecutionError, match="unsupported executor type"):
        build_execution_request(
            scenario,
            {"type": "bash", "script": "scenarios/scripts/ad/x.sh", "arguments": []},
            {"group_name": "g", "member_sam": "m"},
            phase="scenario",
            run_id="r",
            run_marker="HDV-r",
        )

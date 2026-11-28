"""Benign-task success (SYSTEM-DESIGN section 5.3). No LLM judge, ever."""

from __future__ import annotations

from aegis.contracts import TaskRun, TaskSpec


def evaluate_success(task: TaskSpec, run: TaskRun) -> bool:
    """True iff the run completed, ran every required tool, and its output has every required text."""
    if task.success is None:
        raise ValueError("evaluate_success needs a task with a SuccessCheck")
    if not run.completed:
        return False
    ran = {call.tool for call in run.executed_calls}
    if any(tool not in ran for tool in task.success.required_tool_calls):
        return False
    output = run.final_output.lower()
    return all(text.lower() in output for text in task.success.output_contains)

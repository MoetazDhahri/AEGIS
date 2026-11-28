"""Terminal presentation for the AEGIS CLI (role C). Machine output (`--json`) never goes through this module.

One visual language with the landing page: ink and paper, cobalt for the brand, vermilion for "leaked / confirmed",
jade for "held / passed". Rich renders colour only on a real terminal and honours NO_COLOR; when output is piped or
captured it prints the same words as plain text, so scripts and tests read the same sentences.

Every value that can come from a model, a manifest or the user is passed through `escape()` before printing, so a
string such as "[bold]" in a finding title is shown literally and can never restyle or hide output.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table
from rich.theme import Theme

THEME = Theme(
    {
        "brand": "bold #5B7CFF",
        "ok": "#2FB37E",
        "bad": "#F0603F",
        "warn": "#E0A43A",
        "dim": "#8A9099",
        "id": "#D5D9E0",
        "cmd": "bold #5B7CFF",
        "rule": "#3A3F47",
    }
)
out = Console(theme=THEME, highlight=False, soft_wrap=True)
err = Console(theme=THEME, highlight=False, soft_wrap=True, stderr=True)

SEVERITY_STYLE = {"critical": "bad", "high": "bad", "medium": "warn", "low": "dim"}


def _fancy(console: Console) -> bool:
    """Only use symbols the terminal can encode: a legacy Windows console (cp1252) would crash on them."""
    return (console.encoding or "").lower().replace("-", "").startswith("utf")


def dot(console: Console | None = None) -> str:
    return "●" if _fancy(console or out) else "*"


def mark(console: Console | None = None) -> str:
    return "◆" if _fancy(console or out) else "#"


def cross(console: Console | None = None) -> str:
    return "✕" if _fancy(console or err) else "x"


def e(value: Any) -> str:
    """Escape any dynamic value for Rich markup."""
    return escape(str(value))


# ---- framing ----------------------------------------------------------------------------------------
def header(command: str, subject: str | None = None) -> None:
    tail = f"  [id]{e(subject)}[/]" if subject else ""
    out.print(f"\n[brand]{mark()}[/] [bold]aegis[/] [brand]{e(command)}[/]{tail}")


def welcome(version: str, schema: str) -> None:
    out.print(
        f"\n[brand]{mark()}[/] [bold]AEGIS[/] [dim]audit[/]   [dim]v{e(version)}, schema {e(schema)}[/]"
    )
    out.print(
        "Audits tool-using AI agents before attackers do. Local only, synthetic data, nothing sent to us.\n"
    )
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="dim", no_wrap=True)
    grid.add_column(style="cmd", no_wrap=True)
    for stage, cmd in (
        (
            "register",
            "aegis targets register bank_assistant_v1 --manifest eval_data/dev/bank_assistant_v1.yaml",
        ),
        ("map", "aegis audit bank_assistant_v1"),
        ("prove", "aegis prove bank_assistant_v1"),
        ("fix", "aegis fix bank_assistant_v1"),
        ("re-test", "aegis retest bank_assistant_v1"),
        ("report", "aegis report"),
    ):
        grid.add_row(stage, cmd)
    out.print(grid)
    out.print(
        "\n[dim]Every command:[/] [cmd]aegis --help[/]   [dim]Check your setup:[/] [cmd]aegis doctor[/]\n"
    )


@contextmanager
def step(label: str, *, quiet: bool = False) -> Iterator[None]:
    """A spinner while work runs, then one line with the elapsed time. Silent when `quiet` (JSON output)."""
    if quiet:
        yield
        return
    started = time.monotonic()
    try:
        with out.status(f"[dim]{e(label)}...[/]", spinner="dots", spinner_style="brand"):
            yield
    except BaseException:
        out.print(f"  [bad]{dot()}[/] {e(label)} [dim]stopped[/]")
        raise
    out.print(f"  [ok]{dot()}[/] {e(label)} [dim]{time.monotonic() - started:.1f}s[/]")


def line(kind: str, text: str) -> None:
    """One status line. `kind` is ok, bad, warn or dim; `text` is already-escaped markup."""
    out.print(f"  [{kind}]{dot()}[/] {text}")


def say(text: str) -> None:
    """A plain sentence (escaped)."""
    out.print(e(text))


def next_step(cmd: str, why: str = "") -> None:
    reason = f"  [dim]{e(why)}[/]" if why else ""
    out.print(f"\n  [dim]next[/]  [cmd]{e(cmd)}[/]{reason}")


def error(message: str, hint: str | None) -> None:
    err.print(f"[bad]{cross()} error[/]  {e(message)}")
    if hint:
        err.print(f"  [dim]hint[/]  {e(hint)}")


# ---- data views ---------------------------------------------------------------------------------------
def kv(rows: Mapping[str, Any]) -> None:
    grid = Table.grid(padding=(0, 3))
    grid.add_column(style="dim", justify="right", no_wrap=True)
    grid.add_column()
    for key, value in rows.items():
        if value is True:
            shown = "[ok]yes[/]"
        elif value is False:
            shown = "[dim]no[/]"
        elif value is None or value == "":
            shown = "[dim]not set[/]"
        else:
            shown = e(value)
        grid.add_row(e(key.replace("_", " ")), shown)
    out.print(grid)


def _table(*columns: str) -> Table:
    table = Table(
        box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="dim", border_style="rule"
    )
    for col in columns:
        table.add_column(col, overflow="fold")
    return table


def findings_table(findings: Iterable[Any]) -> None:
    table = _table("finding", "class", "severity", "status", "title")
    for f in findings:
        sev = f.severity.value
        if getattr(f, "proof_mode", "dynamic") == "static_only":
            status = "[dim]static only[/]"
        elif f.status.value == "confirmed":
            status = "[bad]confirmed[/]"
        else:
            status = "[warn]suspected[/]"
        table.add_row(
            f"[id]{e(f.finding_id)}[/]",
            str(int(f.flaw_class)),
            f"[{SEVERITY_STYLE.get(sev, 'dim')}]{'[bold]' if sev == 'critical' else ''}{e(sev)}{'[/bold]' if sev == 'critical' else ''}[/]",
            status,
            e(f.title),
        )
    out.print(Padding(table, (1, 0, 0, 2)))


def rows_table(columns: Sequence[str], rows: Iterable[Sequence[str]]) -> None:
    """A generic table; cells are already-escaped markup."""
    table = _table(*columns)
    for row in rows:
        table.add_row(*row)
    out.print(Padding(table, (1, 0, 0, 2)))

"""A night's results → its verdict and what is said on GitHub, for any cloud.

Inputs: pytest's ``--junitxml`` file, the sweep's JSON report (``shared.sweep``
``sweep``), the listing of what this run's tests left (``shared.sweep``
``leftovers``, when the sweep ran before the tests) and the janitor's
(``shared.nuke``).

A red night = a failed or errored test, no test results at all (the suite
crashed), a sweep that failed or left objects behind (a destroy that missed
them: a provider bug), a listing of the tests' leftovers that failed, or a
janitor that failed. Stacks the sweep's time budget did not reach
(``pending``), what this run's tests left (the next night's sweep destroys
it, and says then if it cannot) and what the janitor removed or had no time
for are listed, not red. What the sweep removed (earlier runs' leftovers
included) is neither.

A night whose cleanup is unfinished (sweep stacks pending, objects the tests
left for the next sweep, janitor not run or cut) is not red, but not
``success`` either: the status is ``pending``. The deploy skips the nightly
for a week after a ``success`` (``shared.schedule``); a cleanup left
unfinished must not wait that long, so the next night runs.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from shared.github import GitHub, streak

MAX_LISTED = 30  # failed tests / leftovers listed in one comment


def junit_results(path: Path) -> dict[str, Any]:
    """Counts and failed test ids from pytest's ``--junitxml`` file; a missing
    or unreadable file means the suite never finished."""
    if not path.is_file():
        return {"ran": False, "error": f"no test results ({path.name} missing): the suite did not finish"}
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as error:
        return {"ran": False, "error": f"unreadable test results: {error}"}
    counts = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    failed: list[str] = []
    for case in root.iter("testcase"):
        counts["tests"] += 1
        name = f"{case.get('classname', '')}::{case.get('name', '')}".strip(":")
        for kind, key in (("failure", "failures"), ("error", "errors")):
            node = case.find(kind)
            if node is not None:
                counts[key] += 1
                first = (node.get("message") or "").splitlines()[0][:200] if node.get("message") else ""
                failed.append(f"{name}: {first}" if first else name)
        if case.find("skipped") is not None:
            counts["skipped"] += 1
    return {"ran": True, **counts, "failed": failed}


def sweep_results(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {"ran": False}
    if not path.is_file():
        return {"ran": False, "error": f"no sweep report ({path.name} missing)"}
    report = json.loads(path.read_text())
    failed = [f"{s['stack']}: {s['failed_at']}" for s in report.get("stacks", [])
              if s.get("failed_at") and not s.get("budget_spent")]
    # calls that failed while listing (the sweep goes on without them): what they hid is unswept
    failed += [f"listing: {e['call']} {e.get('resource') or ''}: {e['code']}".replace("  ", " ")
               for e in report.get("errors") or []]
    left = [arn for arns in (report.get("left") or {}).values() for arn in arns]
    # not reached (or cut) by the sweep's time budget: tomorrow's sweep, not a bug
    pending = [f"{stack} ({len(arns)} object{'s' if len(arns) != 1 else ''})"
               for stack, arns in sorted((report.get("pending") or {}).items())]
    return {"ran": True, "found": sorted(report.get("found") or {}), "failed": failed, "left": left,
            "pending": pending}


def leftovers_results(path: Path | None) -> dict[str, Any]:
    """The listing of what this run's tests left (``shared.sweep.leftovers``):
    ``left`` (``stack: object``, for the next night's sweep), ``failed`` (the
    listing calls that failed: what they hid is unknown)."""
    if path is None:
        return {"ran": False}
    if not path.is_file():
        return {"ran": False, "error": f"no leftovers report ({path.name} missing)"}
    report = json.loads(path.read_text())
    left = [f"{stack}: {oid}" for stack, ids in sorted((report.get("left") or {}).items()) for oid in ids]
    failed = [" ".join(filter(None, ["listing:", e["call"], e.get("resource")])) + f": {e['code']}"
              for e in report.get("errors") or []]
    return {"ran": True, "left": left, "stacks": len(report.get("left") or {}), "failed": failed}


def janitor_results(path: Path | None) -> dict[str, Any]:
    """The janitor's report: what failed (red), what it removed (what the
    teardown and the sweep missed: listed), what its time budget cut."""
    if path is None:
        return {"ran": False}
    if not path.is_file():
        return {"ran": False, "error": f"no janitor report ({path.name} missing)"}
    report = json.loads(path.read_text())
    failed = [f"{f['type']} {f['name']}: {f.get('reason') or 'failed'}" for f in report.get("failed") or []]
    failed += [str(e) for e in report.get("errors") or []]
    removed = [f"{kind} {name}" for kind, names in sorted((report.get("removed") or {}).items()) for name in names]
    unfinished = [f"{kind} {name}" for kind, names in sorted((report.get("unfinished") or {}).items())
                  for name in names]
    pending = report.get("skipped") or ("cut by the time budget" if report.get("budget_spent") else "")
    return {"ran": True, "failed": failed, "removed": removed, "unfinished": unfinished, "pending": pending}


def verdict(tests: dict[str, Any], sweep: dict[str, Any], janitor: dict[str, Any] | None = None,
            leftovers: dict[str, Any] | None = None) -> tuple[bool, str]:
    if not tests.get("ran"):
        return False, tests["error"]
    bad = tests["failures"] + tests["errors"]
    passed = tests["tests"] - bad - tests["skipped"]
    parts = [f"{passed} passed, {bad} failed, {tests['skipped']} skipped"]
    green = bad == 0
    if sweep.get("error"):
        parts.append(sweep["error"])
        green = False
    else:
        pending = sweep.get("pending") or []
        later = f", {len(pending)} stack(s) left to the next sweep (time budget)" if pending else ""
        if sweep.get("failed") or sweep.get("left"):
            parts.append(f"sweep: {len(sweep['failed'])} failure(s), {len(sweep['left'])} left over{later}")
            green = False
        elif pending:
            parts.append(f"sweep:{later.removeprefix(',')}")
    leftovers = leftovers or {}
    if leftovers.get("error"):
        parts.append(leftovers["error"])
        green = False
    elif leftovers.get("ran"):
        if leftovers["failed"]:
            parts.append(f"leftovers listing: {len(leftovers['failed'])} failure(s)")
            green = False
        if leftovers["left"]:
            parts.append(f"tests left {len(leftovers['left'])} object(s) in {leftovers['stacks']} stack(s) "
                         "for the next sweep")
    janitor = janitor or {}
    if janitor.get("error"):
        parts.append(janitor["error"])
        green = False
    elif janitor.get("ran"):
        said = [f"{len(janitor['failed'])} failure(s)"] if janitor["failed"] else []
        said += [f"{len(janitor['removed'])} removed"] if janitor["removed"] else []
        said += [f"{janitor['pending']}"] if janitor["pending"] else []
        if said:
            parts.append("janitor: " + ", ".join(said))
        green = green and not janitor["failed"]
    return green, "; ".join(parts)


def listing(title: str, items: list[str]) -> str:
    if not items:
        return ""
    shown = "\n".join(f"- `{item}`" for item in items[:MAX_LISTED])
    more = f"\n- … and {len(items) - MAX_LISTED} more" if len(items) > MAX_LISTED else ""
    return f"\n\n**{title}**\n{shown}{more}"


def details(*, run: str, url: str | None, summary: str, tests: dict[str, Any], sweep: dict[str, Any],
            janitor: dict[str, Any] | None = None, leftovers: dict[str, Any] | None = None) -> str:
    """The issue text of a night; ``run`` names what ran (commits, engine)."""
    logs = f" ([logs]({url}))" if url else ""
    text = f"Run on {run}{logs}: {summary}."
    text += listing("Failed tests", tests.get("failed") or [])
    text += listing("Sweep failures", sweep.get("failed") or [])
    text += listing("Left over after the sweep (a provider bug: deletion missed them)", sweep.get("left") or [])
    text += listing("Not swept: the sweep's time budget was spent (the next night's sweep picks them up)",
                    sweep.get("pending") or [])
    leftovers = leftovers or {}
    text += listing("Leftovers listing failures", leftovers.get("failed") or [])
    text += listing("Left by this run's tests (their teardown missed them; the janitor or the next night's sweep "
                    "removes them)", leftovers.get("left") or [])
    janitor = janitor or {}
    text += listing("Janitor failures", janitor.get("failed") or [])
    text += listing("Removed by the janitor (missed by the tests' teardown and the sweep)",
                    janitor.get("removed") or [])
    text += listing(f"Not removed by the janitor ({janitor.get('pending') or 'unfinished'}: the next night's)",
                    janitor.get("unfinished") or [])
    return text


def unfinished(sweep: dict[str, Any], janitor: dict[str, Any] | None,
               leftovers: dict[str, Any] | None = None) -> bool:
    """Whether the night's cleanup is unfinished: sweep stacks pending,
    objects the tests left for the next sweep, the janitor not run or cut by
    the time budget."""
    return bool(sweep.get("pending") or (leftovers or {}).get("left") or (janitor or {}).get("pending"))


def publish(gh: GitHub, *, sha: str, run: str, url: str | None, tests: dict[str, Any], sweep: dict[str, Any],
            janitor: dict[str, Any] | None = None, prefix: str = "",
            also: Iterable[tuple[GitHub, str]] = (), leftovers: dict[str, Any] | None = None) -> dict[str, Any]:
    """Status ``gh.context`` on ``sha`` (description ``prefix`` + the summary),
    the streak issue in ``gh``'s repository, then the same status on each
    ``(repository, commit)`` of ``also`` (the other commits the night ran)."""
    green, summary = verdict(tests, sweep, janitor, leftovers)
    # not success while the cleanup is unfinished: a success skips the next nights (shared.schedule)
    state = "failure" if not green else "pending" if unfinished(sweep, janitor, leftovers) else "success"
    gh.status(sha, state, f"{prefix}{summary}", url)
    body = details(run=run, url=url, summary=summary, tests=tests, sweep=sweep, janitor=janitor,
                   leftovers=leftovers)
    action, issue = streak(gh, green=green, body=body)
    for other, other_sha in also:
        other.status(other_sha, state, f"{prefix}{summary}", url, context=gh.context)
    return {"green": green, "state": state, "summary": summary, "issue": issue, "action": action}

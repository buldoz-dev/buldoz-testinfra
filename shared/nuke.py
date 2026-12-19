"""A janitor around a ``*-nuke`` tool (ekristen's aws-nuke, azure-nuke,
gcp-nuke: one library, libnuke, so one JSON log and one dry-run/run model):
the last cleanup layer of a night, which needs no tag and no Buldoz.

The cloud's part: the tool's configuration (types, scope, allowlist), its
command line, the ``guard`` that re-checks a would-remove object in plain
Python, and which error lines are ``BENIGN``. This module:

- ``fetch``: download the pinned release for this machine, refuse any other
  SHA-256, extract the binary only (pin file: ``version`` + ``sha256.<arch>``);
- ``parse``: the tool's JSON log → the last state of every object, the scan's
  counts, errors and warnings;
- ``janitor``: dry run → guard (every would-remove object, and at most
  ``max_removals``) → the real run, allowed to remove only what the guard
  passed (``approved``, so what appeared since the dry run stays), all within
  a time budget. Never raises: a failure is in the report (``errors``).
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

MAX_REMOVALS = 300  # more in one night means a filter is wrong, not that the tests leaked that much
MIN_BUDGET = 120.0  # below this, the janitor does not start (two scans and a few deletion passes)


class JanitorError(RuntimeError):
    pass


# ---- the binary


def pinned(pin: Path) -> dict[str, Any]:
    return tomllib.loads(pin.read_text("utf-8"))


def arch(machine: str | None = None, tool: str = "release") -> str:
    machine = (machine or platform.machine()).lower()
    names = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    if machine not in names:
        raise JanitorError(f"no pinned {tool} for machine {machine!r}")
    return names[machine]


Opener = Callable[[str], Any]  # url -> a readable, closable response


def open_url(url: str) -> Any:
    return urllib.request.urlopen(url, timeout=300)  # noqa: S310 - a fixed https URL


def fetch(dest: Path, *, pin: Path, url: Callable[[str, str], str], binary: str, machine: str | None = None,
          opener: Opener = open_url) -> Path:
    """Download the pinned release archive (``url(version, arch)``) for this
    machine, refuse it unless its SHA-256 is the pinned one, and extract the
    ``binary`` file (only it) into ``dest``."""
    spec = pinned(pin)
    version, name = spec["version"], arch(machine, binary)
    where = url(version, name)
    dest.mkdir(parents=True, exist_ok=True)
    archive = dest / f"{binary}.tar.gz"
    digest = hashlib.sha256()
    with opener(where) as response, archive.open("wb") as out:
        while chunk := response.read(1 << 20):
            digest.update(chunk)
            out.write(chunk)
    if digest.hexdigest() != spec["sha256"][name]:
        archive.unlink()
        raise JanitorError(f"{where}: SHA-256 {digest.hexdigest()}, pinned {spec['sha256'][name]}: refused")
    path = dest / binary
    with tarfile.open(archive, "r:gz") as tar:
        member = next((m for m in tar.getmembers() if m.name.lstrip("./") == binary), None)
        if member is None or not member.isfile():
            raise JanitorError(f"{where}: no {binary} file in the archive")
        with tar.extractfile(member) as src, path.open("wb") as out:  # type: ignore[union-attr]
            shutil.copyfileobj(src, out)
    archive.unlink()
    path.chmod(0o755)
    return path


# ---- running and reading the tool

# (command, timeout in seconds) -> (exit code, None when cut by the timeout; stdout + stderr)
Runner = Callable[[list[str], float], tuple[int | None, str]]
Clock = Callable[[], float]


def run_command(command: list[str], timeout: float) -> tuple[int | None, str]:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired as exc:
        out = b"".join(x if isinstance(x, bytes) else (x or "").encode() for x in (exc.stdout, exc.stderr))
        return None, out.decode("utf-8", "replace")
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


REMOVE = {"new", "new-dependency"}  # a dry run's "would remove"
DONE = {"finished"}
UNFINISHED = {"new", "new-dependency", "pending", "pending-dependency", "waiting", "hold"}
LOG_ERRORS = {"error", "fatal", "panic"}


def one_line(text: str, limit: int = 400) -> str:
    return re.sub(r"\s+", " ", text).strip()[:limit]


def parse(output: str) -> dict[str, Any]:
    """The tool's JSON log: the last state of every object it listed (by region,
    type and name), the scan's counts, the errors and warnings it logged. A
    failed object's reason is the error line that follows it in the final list."""
    items: dict[tuple[str, str, str], dict[str, Any]] = {}
    errors: list[str] = []
    warnings: list[str] = []
    scan: dict[str, int] = {}
    last_failed: tuple[str, str, str] | None = None
    for line in output.splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            if line.strip():
                warnings.append(one_line(line))
            continue
        if not isinstance(record, dict):
            continue
        level, msg = record.get("level", ""), str(record.get("msg", ""))
        if "type" in record and "state" in record:
            props = {k.removeprefix("prop:"): v for k, v in record.items() if k.startswith("prop:")}
            name = str(record.get("name") or json.dumps(props, sort_keys=True))
            key = (str(record.get("owner", "")), str(record["type"]), name)
            items[key] = {"region": key[0], "type": key[1], "name": name, "state": record["state"],
                          "msg": msg, "props": props}
            last_failed = key if record["state"] == "failed" else None
            continue
        if msg.startswith("Scan complete"):
            scan = {k: int(record[k]) for k in ("total", "nukeable", "filtered") if k in record}
        detail = " ".join(f"{k}={record[k]}" for k in ("resource_type", "roleName", "arn", "key", "error")
                          if k in record)
        text = one_line(f"{msg} {detail}")
        if level in LOG_ERRORS and last_failed is not None and "reason" not in items[last_failed]:
            items[last_failed]["reason"] = text  # printed right after the failed object (libnuke)
        elif level in LOG_ERRORS:
            errors.append(text)
        elif level == "warning":
            warnings.append(text)
        last_failed = None
    return {"items": list(items.values()), "scan": scan, "errors": errors, "warnings": warnings}


def by_type(items: Iterable[dict[str, Any]], states: set[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for item in items:
        if item["state"] in states:
            out.setdefault(item["type"], []).append(item["name"])
    return {t: sorted(names) for t, names in sorted(out.items())}


_RE2_SPECIAL = re.compile(r"([\\.+*?()|\[\]{}^$])")


def only_filters(types: Iterable[str], approved: Mapping[str, Iterable[str]]) -> dict[str, list[dict[str, Any]]]:
    """For the real run: per type, keep every object but those ``approved``
    (the dry run's would-remove list, as the guard passed it), by name. The
    tool lists again before deleting; without these, what appeared since the
    dry run (another build's objects, code review of 12-17) would go unguarded."""
    out: dict[str, list[dict[str, Any]]] = {}
    for t in types:
        names = sorted(approved.get(t, []))
        pattern = "^(?:" + "|".join(_RE2_SPECIAL.sub(r"\\\1", n) for n in names) + ")$" if names else "^$"
        out[t] = [{"type": "regex", "value": pattern, "invert": True}]  # no property: the object's name
    return out


# error lines that are no failure (warnings in the report, not red): (pattern, why)
Benign = list[tuple[re.Pattern[str], str]]


def benign(error: str, rules: Benign) -> str | None:
    """Why an error line is no failure, or None (it is red)."""
    return next((why for pattern, why in rules if pattern.search(error)), None)


def sort_errors(report: dict[str, Any], parsed: Mapping[str, Any], rules: Benign) -> None:
    """The tool's error lines are red, but the benign ones (warnings)."""
    for error in parsed["errors"]:
        (report["warnings"] if benign(error, rules) else report["errors"]).append(error)
    report["warnings"] += parsed["warnings"]


def log(phase: str, parsed: Mapping[str, Any], rules: Benign) -> None:
    """A readable line per object on stderr (the build log); a benign error
    line as a warning with its reason, once per reason and text."""
    for item in parsed["items"]:
        print(f"janitor {phase}: {item['region']} - {item['type']} - {item['name']} - {item['msg']}"
              + (f" - {item['reason']}" if item.get("reason") else ""), file=sys.stderr)
    seen: dict[str, int] = {}
    for error in parsed["errors"]:
        seen[error] = seen.get(error, 0) + 1
    for error, count in seen.items():
        why = benign(error, rules)
        times = f" (x{count})" if count > 1 else ""
        print(f"janitor {phase}: " + (f"warning: {error}{times} - {why}" if why else f"error: {error}{times}"),
              file=sys.stderr)


def failed(report: Mapping[str, Any]) -> bool:
    return bool(report.get("errors") or report.get("failed"))


# (running store ids, approved objects by type or None for the dry run) -> the tool's configuration
Config = Callable[[list[str], Mapping[str, Iterable[str]] | None], dict[str, Any]]
# (binary, configuration file, real run) -> the command line
Command = Callable[[str, Path, bool], list[str]]
# (a would-remove object of ``parse``, running store ids) -> why it must stay, or None
Guard = Callable[[Mapping[str, Any], Iterable[str]], str | None]


def janitor(*, work: Path, version: str, nuke: Callable[[Path], Path], config: Config, command: Command,
            guard: Guard, run: Runner = run_command, budget: float | None = None, clock: Clock = time.monotonic,
            dry_run_only: bool = False, running: Iterable[str] = (),
            still_running: Callable[[], Iterable[str]] | None = None, rules: Benign = (), tool: str = "nuke",
            max_removals: int = MAX_REMOVALS, min_budget: float = MIN_BUDGET) -> dict[str, Any]:
    """Dry run, guard, real run. ``nuke(work)`` returns the binary (``fetch``, or a
    given one). ``running``: store ids of other nightly runs still going, whose
    objects are kept (``still_running`` asks again before the real run).
    ``tool``: the tool's name in the report.
    Never raises: a failure is in the report (``errors``)."""
    running = sorted(running)
    report: dict[str, Any] = {"version": version, "budget_seconds": budget, "removed": {},
                              "failed": [], "unfinished": {}, "errors": [], "warnings": [], "running": running}
    start = clock()
    if budget is not None and budget < min_budget:
        report["skipped"] = f"time budget spent ({max(budget, 0):.0f} s left)"
        return report

    def left() -> float:
        return 3600.0 if budget is None else budget - (clock() - start)

    try:
        work.mkdir(parents=True, exist_ok=True)
        binary = str(nuke(work))
        path = work / "nuke-config.json"
        path.write_text(json.dumps(config(running, None), indent=1) + "\n", "utf-8")

        code, output = run(command(binary, path, False), left())
        listing = parse(output)
        log("dry run", listing, rules)
        report["listing"] = {"would_remove": by_type(listing["items"], REMOVE), "scan": listing["scan"],
                             "exit": code}
        sort_errors(report, listing, rules)
        if code is None:
            report["budget_spent"] = True
            return report
        if code != 0:
            report["errors"].append(f"{tool} dry run: exit {code}")
            return report
        doomed = [i for i in listing["items"] if i["state"] in REMOVE]
        refused = [f"{i['type']} {i['name']}: {why}" for i in doomed if (why := guard(i, running))]
        if refused:
            report["errors"] += [f"guard: refusing the run, the dry run would remove {r}" for r in refused]
            return report
        if len(doomed) > max_removals:
            report["errors"].append(f"guard: refusing the run, the dry run would remove {len(doomed)} objects "
                                    f"(more than {max_removals}: a filter is wrong)")
            return report
        if not doomed or dry_run_only:
            return report
        if left() < min_budget / 2:
            report["budget_spent"] = True  # listed, nothing deleted: the next night's
            report["unfinished"] = report["listing"]["would_remove"]
            return report

        if still_running is not None:  # a build started since the dry run: its objects are its own
            now_running = sorted(set(running) | set(still_running()))
            refused = [f"{i['type']} {i['name']}: {why}" for i in doomed if (why := guard(i, now_running))]
            if refused:
                report["errors"] += [f"guard: refusing the run, it would remove {r}" for r in refused]
                return report
            running = report["running"] = now_running
        approved = by_type(doomed, REMOVE)
        path = work / "nuke-config-run.json"
        path.write_text(json.dumps(config(running, approved), indent=1) + "\n", "utf-8")
        code, output = run(command(binary, path, True), left())
        result = parse(output)
        log("run", result, rules)
        report["exit"] = code
        sort_errors(report, result, rules)
        report["removed"] = by_type(result["items"], DONE)
        report["failed"] = [{"type": i["type"], "name": i["name"], "reason": i.get("reason", "")}
                            for i in result["items"] if i["state"] == "failed"]
        report["unfinished"] = by_type(result["items"], UNFINISHED)
        if code is None:
            report["budget_spent"] = True  # what is unfinished is the next night's
        elif code != 0 and not report["failed"]:
            report["errors"].append(f"{tool} run: exit {code}")
    except Exception as exc:  # noqa: BLE001 - reported (red), the build goes on to the report
        report["errors"].append(f"{type(exc).__name__}: {exc}")
    return report

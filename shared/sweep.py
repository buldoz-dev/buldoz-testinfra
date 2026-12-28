"""The owner sweep of any cloud: destroy whatever the real-cloud tests left
behind, found through Buldoz's own ownership markers.

Every test store of a run carries one store id (``store_id_for``, from the
build's id), so every object a test created carries ``managed-by=<that id>``
and ``stack=<the test's stack>`` (``buldoz:managed-by`` / ``buldoz:stack`` on
AWS). The sweep takes this run's store, and the stores of the project's other
runs once they are over (``finished``): two runs may overlap, neither sweeps
what the other is still using, and a run cut by its timeout is swept by the
next. For each stack found (``jobs`` at a time):

1. a throwaway project (the cloud's ``files``: ``buldoz.toml`` + a program
   declaring only the cloud's backend) and a SQLite store initialised under
   the store id;
2. ``bdz state rebuild``: rows rebuilt from the markers;
3. ``bdz apply --destroy --yes``: everything rebuilt is deleted;
4. the objects of the rebuild's conflicts are deleted directly (``delete``):
   two objects claiming one address are a conflict rebuild never resolves
   (engine RB-03): no row, nothing for the destroy.

Then the markers are listed again: what is still there is reported as left
over (a provider bug worth an issue); what is already being deleted
(``deleting``) is neither swept again nor left over. A call that fails while
listing is recorded in ``errors`` and the sweep goes on with what it found.

The cloud's part is the **owner interface**: ``Discover`` lists
``{(store id, stack): [object id, …]}`` for the store ids ``accept`` takes;
``Deleting`` tells an object already going; ``Deleter`` deletes one object
by its Buldoz pid; ``Finished`` tells a store whose run is over.

Time budget: each stack takes a rebuild (minutes on a real cloud), and the
build must still have time for the tests, the janitor and the report. Once the
budget is spent no stack is started: those left are reported as ``pending``
(the next night's sweep picks them up), and a running stack's commands are cut
at the budget (``budget_until``).

When the sweep runs before the tests (the AWS nightly: the tests leave it no
time after them), this run's store is still empty: what the tests then leave
is only listed (``leftovers``: the markers, no rebuild, no destroy) and swept
by the next night's run.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import tempfile
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

# What a stack and a store id may be (the IR's stack pattern, docs/specs/m0/ir.schema.json;
# a store id is 26 base32 characters): both become paths and command arguments, and the
# markers they come from are anyone's who may tag an object of the account.
VALID_STACK = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
VALID_STORE = re.compile(r"[a-z2-7]{26}")

STACK_TIMEOUT = 1800.0  # one bdz command of one stack, at most
RESERVE = 300.0  # left for the report (and the build's own teardown) before the build's timeout
JANITOR_RESERVE = 600.0  # left for the janitor when it runs right after the sweep (it spends up to RESERVE)
DEFAULT_BUDGET = 1800.0  # outside the runner, or without its timeout
JOBS = 4  # stacks swept at a time; each runs bdz and a provider process, mostly waiting on the cloud


def valid_owner(store: str, stack: str) -> bool:
    """Whether ``store`` and ``stack`` (marker values) are a store id and a stack name."""
    return bool(VALID_STORE.fullmatch(store) and VALID_STACK.fullmatch(stack))


def store_id_for(build_id: str, prefix: str) -> str:
    """The store id of one nightly build: ``prefix`` + base32 characters of the
    build id's SHA-256, 26 of a-z/2-7 as the engine wants. Each run tags its
    objects with its own id, so two runs never sweep each other's."""
    digest = base64.b32encode(hashlib.sha256(build_id.encode()).digest()).decode().lower()
    return (prefix + digest)[:26]


def record(errors: list[dict[str, str]], call: str, exc: Exception, resource: str = "") -> None:
    """A failed call in the report's ``errors`` (the SDK's error code when it has one)."""
    code = getattr(exc, "response", {}).get("Error", {}).get("Code") or type(exc).__name__
    errors.append({"call": call, "resource": resource, "code": code, "message": str(exc)[:500]})


def budget_until(started: float | None, timeout_minutes: float | None, now: float, reserve: float = RESERVE,
                 default: float = DEFAULT_BUDGET) -> float:
    """Seconds a step may spend: until ``reserve`` before the build's end
    (``started``, epoch seconds, + ``timeout_minutes``) when both are known,
    else ``default``. Never negative."""
    if started is None or timeout_minutes is None:
        return default
    return max(0.0, started + timeout_minutes * 60 - reserve - now)


# (accept: store id -> bool, store ids to filter on server-side or None, errors) -> {(store, stack): [id, …]}
Discover = Callable[[Callable[[str], bool], list[str] | None, list[dict[str, str]]],
                    dict[tuple[str, str], list[str]]]
# store id -> True when its objects may be swept (its run is over)
Finished = Callable[[str], bool]
# (command, cwd, timeout in seconds) -> the finished process
Runner = Callable[[list[str], Path, float], subprocess.CompletedProcess]
Clock = Callable[[], float]
# pid -> "deleted" | "gone"; raises when the delete fails
Deleter = Callable[[str], str]
# object id -> True when the object is already being deleted (or gone)
Deleting = Callable[[str], bool]


def finished_from(states: Mapping[str, str] | None, *, running: str = "IN_PROGRESS",
                  always: tuple[str, ...] = ()) -> Finished:
    """``Finished`` from ``{store id: build status}`` of the project's recent
    builds: a store is finished when its build is among them and no longer
    ``running`` (and the ``always`` ones). A store of no known build is not: it
    may be a build started since, or one older than the recent builds. Unknown
    (``states`` None, a failed call): no other store is finished."""
    if states is None:
        return lambda store_id: False
    return lambda store_id: store_id in always or states.get(store_id, running) != running


def split(found: Mapping[str, list[str]], deleting: Deleting) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """``found`` as (live, being deleted), stacks without any left out."""
    live: dict[str, list[str]] = {}
    going: dict[str, list[str]] = {}
    for stack, ids in found.items():
        for oid in ids:
            (going if deleting(oid) else live).setdefault(stack, []).append(oid)
    return live, going


def conflicts_of(stdout: str) -> list[dict[str, Any]]:
    """The conflicts of a ``bdz --json state rebuild`` (its report event)."""
    for line in reversed((stdout or "").splitlines()):
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and isinstance(event.get("conflicts"), list):
            return event["conflicts"]
    return []


def run_command(command: list[str], cwd: Path, timeout: float) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def sweep_stack(stack: str, *, store_id: str, files: Mapping[str, str], bdz: list[str], workdir: Path,
                run: Runner = run_command, deadline: float | None = None, clock: Clock = time.monotonic,
                delete: Deleter | None = None) -> dict[str, Any]:
    """Rebuild ``stack`` from its markers into a throwaway project (``files``:
    name → text) and store, then destroy it, then ``delete`` the objects of the
    rebuild's conflicts (``direct``: pid → outcome; a failure fails the stack at
    ``conflicts``). ``deadline`` (on ``clock``): no command runs past it (a cut
    command fails the stack, ``budget_spent``)."""
    root = workdir / stack
    root.mkdir(parents=True)
    for name, text in files.items():
        (root / name).write_text(text, "utf-8")
    steps = [("init", [*bdz, "state", "init", "--store-id", store_id]),
             ("rebuild", [*bdz, "--json", "state", "rebuild"]),
             ("destroy", [*bdz, "--json", "apply", "--destroy", "--yes"])]
    out: dict[str, Any] = {"stack": stack, "steps": {}}
    conflicts: list[dict[str, Any]] = []
    for name, command in steps:
        timeout = STACK_TIMEOUT if deadline is None else min(STACK_TIMEOUT, deadline - clock())
        try:
            if timeout <= 0:
                raise subprocess.TimeoutExpired(command, 0)  # the budget is spent: not even started
            proc = run(command, root, timeout)
        except (OSError, subprocess.SubprocessError) as exc:  # a timeout, no bdz: this stack only
            out["steps"][name] = {"exit": None, "stdout": "", "stderr": f"{type(exc).__name__}: {exc}"[-2000:]}
            out["failed_at"] = name
            if isinstance(exc, subprocess.TimeoutExpired) and timeout < STACK_TIMEOUT:
                out["budget_spent"] = True  # cut by the sweep's budget, not by the stack: pending
            break
        out["steps"][name] = {"exit": proc.returncode, "stdout": (proc.stdout or "")[-2000:],
                              "stderr": (proc.stderr or "")[-2000:]}
        if name == "rebuild":
            conflicts = conflicts_of(proc.stdout)
        if proc.returncode not in (0, 2):  # 2: changes planned/applied (--detailed-exitcode style)
            out["failed_at"] = name
            break
    pids = sorted({pid for c in conflicts for pid in c.get("pids") or []})
    if pids and delete is not None:
        out["direct"] = {}
        for pid in pids:
            try:
                out["direct"][pid] = delete(pid)
            except Exception as exc:  # noqa: BLE001 - this object only: the rest is still deleted
                out["direct"][pid] = f"{getattr(exc, 'error_class', type(exc).__name__)}: {exc}"[:500]
                out.setdefault("failed_at", "conflicts")
    return out


def label(store: str, stack: str, own: str) -> str:
    """A stack's name in the report: bare for this run's store, else ``<store>/<stack>``."""
    return stack if store == own else f"{store}/{stack}"


def sweep(*, discover: Discover, store_id: str, files: Callable[[str], Mapping[str, str]], bdz: list[str],
          run_prefix: str, run: Runner = run_command, workdir: Path | None = None, budget: float | None = None,
          clock: Clock = time.monotonic, delete: Deleter | None = None,
          deleting: Callable[[list[dict[str, str]]], Deleting] | None = None,
          finished: Callable[[list[dict[str, str]]], Finished] | None = None, jobs: int = 1) -> dict[str, Any]:
    """Discover, sweep each stack while ``budget`` seconds (None: no limit) are
    not spent, ``jobs`` stacks at a time, list again. ``pending``: what the
    stacks the budget did not reach (or cut) still hold; ``left``: what the
    swept stacks still hold; ``deleting``: objects already being deleted
    (``deleting(errors)`` tells them; default: none), neither swept nor left over.

    The stores swept: ``store_id`` (this run's), and with ``finished`` every
    other nightly store (``run_prefix``) whose run ``finished(errors)`` says is
    over; a store whose run is still going is left alone (``running`` in the
    report). This run's stacks go first. Report keys: ``label``."""
    deadline = None if budget is None else clock() + budget
    errors: list[dict[str, str]] = []
    going = deleting(errors) if deleting is not None else (lambda oid: False)
    over = finished(errors) if finished is not None else None
    running: set[str] = set()

    def accept(store: str) -> bool:
        if store == store_id:
            return True
        if over is None or not store.startswith(run_prefix):
            return False
        if over(store):
            return True
        running.add(store)
        return False

    def listed() -> dict[str, list[str]]:
        values = None if over is not None else [store_id]  # all stores: filtered by accept
        found = discover(accept, values, errors)
        stacks[:] = sorted(set(stacks) | set(found), key=lambda k: (k[0] != store_id, k))
        return {label(store, stack, store_id): ids for (store, stack), ids in found.items()}

    stacks: list[tuple[str, str]] = []
    found, already = split(listed(), going)
    todo = [(store, stack) for store, stack in stacks if label(store, stack, store_id) in found]
    report: dict[str, Any] = {"store_id": store_id, "found": found, "stacks": [], "errors": errors,
                              "budget_seconds": budget, "jobs": jobs}
    pending: list[str] = []
    with tempfile.TemporaryDirectory(prefix="bdz-sweep-") as tmp:
        base = workdir or Path(tmp)

        def one(store: str, stack: str) -> dict[str, Any] | None:
            if deadline is not None and clock() >= deadline:
                return None  # not started: pending
            out = sweep_stack(stack, store_id=store, files=files(stack), bdz=bdz,
                              workdir=base if store == store_id else base / store, run=run, deadline=deadline,
                              clock=clock, delete=delete)
            out["stack"] = label(store, stack, store_id)
            return out

        # one stack per worker; with jobs=1 in order, each started only while the budget lasts
        with ThreadPoolExecutor(max_workers=max(1, jobs), thread_name_prefix="sweep") as pool:
            futures = [(store, stack, pool.submit(one, store, stack)) for store, stack in todo]
            for store, stack, future in futures:
                out = future.result()
                if out is None or out.get("budget_spent"):
                    pending.append(label(store, stack, store_id))
                if out is not None:
                    report["stacks"].append(out)
    remaining, going_now = split(listed(), going) if found else ({}, {})
    report["pending"] = {stack: ids for stack, ids in remaining.items() if stack in pending}
    report["left"] = {stack: ids for stack, ids in remaining.items() if stack not in pending}
    report["deleting"] = {stack: sorted(set(already.get(stack, [])) | set(going_now.get(stack, [])))
                          for stack in sorted(set(already) | set(going_now))}
    report["running"] = sorted(running)  # other runs still going: their objects are theirs
    return report


def leftovers(*, discover: Discover, store_id: str,
              deleting: Callable[[list[dict[str, str]]], Deleting] | None = None) -> dict[str, Any]:
    """What this run's tests left: the objects still carrying ``store_id``'s
    markers, listed once, neither rebuilt nor destroyed (the next night's sweep
    does that, as for any finished run). ``left``: the live ones by stack;
    ``deleting``: those already going (``sweep``'s rule); ``errors``: failed
    listing calls."""
    errors: list[dict[str, str]] = []
    going = deleting(errors) if deleting is not None else (lambda oid: False)
    found = discover(lambda store: store == store_id, [store_id], errors)
    left, already = split({stack: ids for (_, stack), ids in found.items()}, going)
    return {"store_id": store_id, "left": left, "deleting": already, "errors": errors}


def leftovers_exit_code(report: Mapping[str, Any]) -> int:
    """The listing's exit: 1 when a listing call failed (what it hid is
    unknown). Leftovers themselves are no failure: the next night sweeps them."""
    return 1 if report["errors"] else 0


def exit_code(report: Mapping[str, Any]) -> int:
    """The sweep's exit: 1 when something is left over, a listing call failed
    or a stack failed (pending stacks are the next night's, not a failure)."""
    failed = report["errors"] or any("failed_at" in s and not s.get("budget_spent") for s in report["stacks"])
    return 0 if not report["left"] and not failed else 1

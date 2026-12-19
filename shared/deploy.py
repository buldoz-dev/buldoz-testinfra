"""The deploy runner of any cloud's test-infra stack: ``bdz`` applies exactly
the plan it showed, and refuses what would destroy.

1. bundle: the provider's registry bundle is built on the checked-out commit
   (the cloud's ``bundle`` callable);
2. store: the first run initialises the empty remote store with the stack's
   fixed store id (so a lost store is rebuilt from the ownership tags with the
   same id); ``initialised`` says whether it holds anything;
3. ``bdz plan --out``: a plan file, rendered in the build log (``bdz show``);
4. guard: a plan that deletes, replaces or releases anything is refused
   unless ``allow_destructive`` (``BULDOZ_DEPLOY_ALLOW_DESTRUCTIVE=1``);
   blocked actions are refused too;
5. ``bdz apply <plan file> --expect-hash``: exactly what was planned and logged.

``DeployFailed`` names the stage that failed. ``publish`` puts the outcome on
GitHub: a commit status on the deployed commit; a failure also goes in the
nightly's failure-streak issue (a green deploy does not end a streak: the
night does).
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from shared.github import GitHub, streak
from shared.results import listing

DESTRUCTIVE = ("delete", "replace.create", "replace.delete", "release")
ALLOW_DESTRUCTIVE = "BULDOZ_DEPLOY_ALLOW_DESTRUCTIVE"
FORCE_NIGHTLY = "BULDOZ_NIGHTLY_FORCE"
TAIL = 3000  # characters of a failed command's stderr kept

Runner = Callable[[list[str], Path], subprocess.CompletedProcess]


class DeployFailed(Exception):
    def __init__(self, stage: str, message: str, actions: list[dict[str, Any]] | None = None):
        super().__init__(f"{stage}: {message}")
        self.stage, self.message, self.actions = stage, message, actions or []


def run_command(command: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=1500)


def events(stream: str | None) -> list[dict[str, Any]]:
    """The ``--json`` events of a ``bdz`` output (one JSON object per line)."""
    found = []
    for line in (stream or "").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and "event" in event:
            found.append(event)
    return found


def last_event(stdout: str, kind: str) -> dict[str, Any] | None:
    """The last ``--json`` event of ``kind``."""
    found = [event for event in events(stdout) if event.get("event") == kind]
    return found[-1] if found else None


def failure(proc: subprocess.CompletedProcess) -> str:
    """The ``error`` events' messages of a ``--json`` run, else the output's tail."""
    errors = [event.get("message", "") for stream in (proc.stdout, proc.stderr)
              for event in events(stream) if event.get("event") == "error"]
    if errors:
        return "\n".join(errors)[-TAIL:]
    return (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[-TAIL:]


def counts(actions: list[dict[str, Any]]) -> str:
    if not actions:
        return "no changes"
    return ", ".join(f"{n} {kind}" for kind, n in sorted(Counter(a["kind"] for a in actions).items()))


def guard(plan: dict[str, Any], *, allow_destructive: bool) -> list[str]:
    problems = [] if allow_destructive else [
        f"{a['kind']} {a['address']}" for a in plan.get("actions") or [] if a["kind"] in DESTRUCTIVE]
    problems += [f"blocked {b.get('address')}: {b.get('message', '')}"
                 for b in (plan.get("summary") or {}).get("blocked") or []]
    return problems


def apply_stack(*, bdz: list[str], root: Path, store_id: str, store_url: str, initialised: Callable[[], bool],
                bundle: Callable[[], Path], allow_destructive: bool = False, run: Runner = run_command,
                log: Callable[[str], None] = print, plan_dir: Path | None = None) -> dict[str, Any]:
    """Bundle → init (first run) → plan → guard → apply of the stack in ``root``
    (its ``buldoz.toml``). ``DeployFailed`` names the stage."""
    try:
        log(f"registry bundle: {bundle()}")
    except Exception as exc:  # noqa: BLE001 - reported as the deploy's failed stage
        raise DeployFailed("bundle", f"{type(exc).__name__}: {exc}") from exc
    if not initialised():
        log(f"empty store {store_url}: bdz state init --store-id {store_id}")
        proc = run([*bdz, "state", "init", "--store-id", store_id], root)
        if proc.returncode:
            raise DeployFailed("init", failure(proc))
    with tempfile.TemporaryDirectory(prefix="bdz-deploy-") as tmp:
        out = plan_dir or Path(tmp)
        proc = run([*bdz, "--json", "plan", "--out", str(out)], root)
        plan = last_event(proc.stdout, "plan")
        if proc.returncode or plan is None or not plan.get("plan_path"):
            raise DeployFailed("plan", failure(proc))
        actions = list(plan.get("actions") or [])
        path = str(root / plan["plan_path"])  # an absolute plan_path stays as it is
        shown = run([*bdz, "show", path], root)
        log(shown.stdout if shown.returncode == 0 else failure(shown))
        problems = guard(plan, allow_destructive=allow_destructive)
        if problems:
            raise DeployFailed("guard", f"refused ({ALLOW_DESTRUCTIVE}=1 allows deletes and replaces): "
                                        + "; ".join(problems), actions)
        # --expect-hash: the plan this build made and just showed, so apply checks the file
        # still hashes to it. Needed since engine #47 when the store has no HMAC key (the
        # test-infra stores are keyless): no .auth sidecar is written, and apply refuses an
        # unauthenticated plan unless the reviewed hash is given.
        proc = run([*bdz, "--json", "apply", path, "--expect-hash", plan["plan_hash"]], root)
        applied = last_event(proc.stdout, "apply") or {}
        if proc.returncode:
            raise DeployFailed("apply", applied.get("message") or failure(proc), actions)
    return {"ok": True, "summary": f"applied: {counts(actions)}", "actions": actions,
            "outcomes": applied.get("outcomes") or {}}


def details(*, run: str, url: str | None, outcome: dict[str, Any]) -> str:
    """The issue text of a failed deploy; ``run`` names the commits deployed."""
    logs = f" ([logs]({url}))" if url else ""
    text = (f"Deploy of test-infra failed at **{outcome['stage']}** on {run}{logs}; the nightly run was not "
            f"started.\n\n```\n{outcome['message']}\n```")
    planned = [f"{a['kind']} {a['address']}" for a in outcome.get("actions") or []]
    return text + listing("Planned", planned)


def publish(gh: GitHub, *, sha: str, run: str, url: str | None, outcome: dict[str, Any], context: str,
            issues: GitHub | None = None) -> dict[str, Any]:
    """Status ``context`` on ``sha`` in ``gh``'s repository; a failure also
    opens or feeds the streak issue of ``issues`` (default ``gh``)."""
    description = f"test-infra {outcome['summary']}" if outcome["ok"] else \
        f"test-infra failed at {outcome['stage']}: {outcome['message'].splitlines()[-1] if outcome['message'] else ''}"
    gh.status(sha, "success" if outcome["ok"] else "failure", description, url, context=context)
    if outcome["ok"]:  # a green deploy does not end a red streak: the night does
        return {"action": "none"}
    action, issue = streak(issues or gh, green=False, body=details(run=run, url=url, outcome=outcome))
    return {"action": action, "issue": issue}

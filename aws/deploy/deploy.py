"""Deploy job of test-infra (buldoz-aws docs/plan/m4-real-aws.md § Deploy):
apply the Buldoz stack test-infra, report on GitHub, then start the nightly run.

Runs in the bootstrap's deploy project (bootstrap.cfn.yaml: project and role
``buldoz-bootstrap-deploy``) after buildspec.yml checked the repositories out:
buldoz-testinfra (this repository: the stack, this script), buldoz-aws (the
provider, its environment and the registry bundle the stack's buldoz.toml
names), the engine and buldoz-python at the commits pinned there. Run from
the buldoz-aws checkout (``uv run``: its environment), next to this one.

1. store: the first run initialises the empty S3 store (``BULDOZ_STORE``) with
   the stack's fixed store id;
2. ``bdz plan --out``: a plan file, rendered in the build log;
3. guard **(proposal)**: a plan that deletes, replaces or releases anything
   is refused unless the build was started with
   ``BULDOZ_DEPLOY_ALLOW_DESTRUCTIVE=1``; blocked actions are refused too.
   (The runner role is also ``protect``-ed in main.py: the engine refuses to
   plan its deletion or replacement at all.)
4. ``bdz apply <plan file>``: exactly what was planned and logged;
   (1-4: ``shared.deploy``)
5. GitHub: commit status ``deploy-test-infra`` on the deployed buldoz-testinfra
   commit; a failure also goes in the nightly's failure-streak issue in
   buldoz-aws (report.py), and the nightly is not started **(proposal)**;
6. ``codebuild:StartBuild`` of the nightly project on the same commits
   (``PROVIDER_REF``: buldoz-aws, ``TESTINFRA_REF``: this repository), unless
   both commits' latest ``nightly-aws`` status is green and less than a week
   old (``shared.schedule``): nothing moved on either main, so the night only
   re-applies test-infra; the weekly rerun still catches AWS-side changes.
   ``BULDOZ_NIGHTLY_FORCE=1`` runs it anyway.

Usage::

    python deploy.py --sha <buldoz-testinfra commit> --provider <buldoz-aws commit>
                     --engine <buldoz commit> [--bdz bdz] [--no-report] [--no-nightly]

Environment: ``BULDOZ_STORE`` and ``BULDOZ_CONFIG_*`` (read by bdz),
``GITHUB_APP_SECRET``, ``TESTINFRA_REPO``, ``PROVIDER_REPO``,
``CODEBUILD_BUILD_URL``, ``BULDOZ_NIGHTLY_FORCE``; the ambient
AWS credentials (``AWS_ENDPOINT_URL`` when set: Floci).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]  # aws/: buldoz.toml, main.py
sys.path[:0] = [str(ROOT), str(ROOT / "nightly"), str(ROOT.parent)]  # policies, report; shared/

import policies  # noqa: E402
import report  # noqa: E402

from shared import deploy as _deploy  # noqa: E402
from shared import schedule  # noqa: E402
from shared.deploy import (  # noqa: E402,F401 - this module's API, as before the move
    ALLOW_DESTRUCTIVE,
    DESTRUCTIVE,
    FORCE_NIGHTLY,
    TAIL,
    DeployFailed,
    Runner,
    counts,
    guard,
    last_event,
)
from shared.deploy import run_command as _run  # noqa: E402
from shared.schedule import RERUN_AFTER  # noqa: E402,F401

STORE_ID = "m2gza2chktjdn7z6vmuvdztsad"  # the stack's for good: 26 of a-z, 2-7
CONTEXT = "deploy-test-infra"
TESTINFRA_REPO = "buldoz-dev/buldoz-testinfra"
PROVIDER_REPO = "buldoz-dev/buldoz-aws"


def store_initialised(s3: Any, url: str) -> bool:
    parsed = urlparse(url)
    prefix = parsed.path.strip("/")
    page = s3.list_objects_v2(Bucket=parsed.netloc, Prefix=f"{prefix}/" if prefix else "", MaxKeys=1)
    return bool(page.get("KeyCount") or page.get("Contents"))


def build_bundle() -> Path:
    """The AWS registry bundle is built, not checked in (buldoz-aws
    docs/plan/m2-cloudcontrol-generic.md): build it on the checked-out
    buldoz-aws commit (about 25 s), refusing a root the report doesn't record."""
    from buldoz_aws.registry.build import ensure

    return ensure()


def deploy(*, bdz: list[str], s3: Any, store_url: str, allow_destructive: bool = False, run: Runner = _run,
           log: Callable[[str], None] = print, plan_dir: Path | None = None,
           bundle: Callable[[], Path] = build_bundle) -> dict[str, Any]:
    """Bundle → init (first run) → plan → guard → apply. ``DeployFailed`` names the stage."""
    return _deploy.apply_stack(bdz=bdz, root=ROOT, store_id=STORE_ID, store_url=store_url,
                               initialised=lambda: store_initialised(s3, store_url), bundle=bundle,
                               allow_destructive=allow_destructive, run=run, log=log, plan_dir=plan_dir)


def run_text(*, sha: str, engine: str, provider: str | None = None) -> str:
    """The commits deployed, for the issue."""
    aws = f" and buldoz-aws `{provider[:12]}`" if provider else ""
    return f"buldoz-testinfra `{sha[:12]}`{aws} with engine buldoz `{engine[:12]}`"


def details(*, sha: str, engine: str, url: str | None, outcome: dict[str, Any], provider: str | None = None) -> str:
    return _deploy.details(run=run_text(sha=sha, engine=engine, provider=provider), url=url, outcome=outcome)


def publish(gh: report.GitHub, *, sha: str, engine: str, url: str | None, outcome: dict[str, Any],
            provider: str | None = None, issues: report.GitHub | None = None) -> dict[str, Any]:
    """Status ``deploy-test-infra`` on ``sha`` (the buldoz-testinfra commit, in
    ``gh``'s repository); a failure feeds the streak issue of ``issues``
    (buldoz-aws; default ``gh``)."""
    return _deploy.publish(gh, sha=sha, run=run_text(sha=sha, engine=engine, provider=provider), url=url,
                           outcome=outcome, context=CONTEXT, issues=issues)


def nightly_skip(gh: report.GitHub, sha: str, *, now: datetime,
                 also: list[tuple[report.GitHub, str]] | None = None) -> str | None:
    """Why the nightly is not needed on ``sha`` (and the commits of ``also``),
    or None to run it (``shared.schedule``)."""
    return schedule.skip_reason([(gh, sha), *(also or [])], now=now, context=report.CONTEXT)


def nightly_running(codebuild: Any, project: str) -> str | None:
    """Why not to start ``project`` now: a build of it still running, or None.
    One night at a time (code review of 12-17): the per-run store ids keep two
    builds' tests apart, but a sweep or janitor still sees objects another
    build created after it looked. ``codebuild:ListBuildsForProject`` and
    ``BatchGetBuilds`` (the deploy role's ``NightlyBuilds``)."""
    ids = codebuild.list_builds_for_project(projectName=project, sortOrder="DESCENDING").get("ids", [])[:10]
    builds = codebuild.batch_get_builds(ids=ids).get("builds", []) if ids else []
    going = [b["id"] for b in builds if b.get("buildStatus") == "IN_PROGRESS"]
    return f"nightly not started: {', '.join(going)} still running" if going else None


def start_nightly(codebuild: Any, project: str, sha: str, testinfra: str | None = None) -> str:
    """Start the nightly on buldoz-aws ``sha`` (and buldoz-testinfra
    ``testinfra``); ``<build id> (timeout N min)``. The timeout is asked
    explicitly: builds of the project ran with 45 min while it said 60, then 90
    (StartBuild answered 45 without any override; cause not visible to the
    reader role); the answer shows whether the override holds."""
    env = [{"name": "PROVIDER_REF", "value": sha, "type": "PLAINTEXT"}]
    if testinfra:
        env.append({"name": "TESTINFRA_REF", "value": testinfra, "type": "PLAINTEXT"})
    build = codebuild.start_build(projectName=project, timeoutInMinutesOverride=policies.NIGHTLY_TIMEOUT_MINUTES,
                                  environmentVariablesOverride=env)["build"]
    return f"{build['id']} (timeout {build.get('timeoutInMinutes', '?')} min)"


def _client(service: str, region: str | None) -> Any:
    import botocore.session

    return botocore.session.Session().create_client(service, region_name=region)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--sha", required=True, help="the buldoz-testinfra commit deployed")
    parser.add_argument("--provider", required=True, help="the buldoz-aws commit (the provider, BULDOZ_REV)")
    parser.add_argument("--engine", required=True, help="the buldoz commit (BULDOZ_REV)")
    parser.add_argument("--bdz", default="bdz", help="the bdz command (split on spaces)")
    parser.add_argument("--repo", default=os.environ.get("TESTINFRA_REPO", TESTINFRA_REPO))
    parser.add_argument("--provider-repo", default=os.environ.get("PROVIDER_REPO", PROVIDER_REPO))
    parser.add_argument("--secret-id", default=os.environ.get("GITHUB_APP_SECRET"))
    parser.add_argument("--url", default=os.environ.get("CODEBUILD_BUILD_URL"))
    parser.add_argument("--nightly", default=policies.NIGHTLY_PROJECT, help="project started after the deploy")
    parser.add_argument("--no-report", action="store_true", help="nothing on GitHub (local runs)")
    parser.add_argument("--no-nightly", action="store_true", help="do not start the nightly")
    args = parser.parse_args(argv)
    store_url = os.environ.get("BULDOZ_STORE", "")
    if not store_url.startswith("s3://"):
        parser.error("BULDOZ_STORE must be the bootstrap's S3 store (output StoreUrl), got " + repr(store_url))
    if not args.no_report and not args.secret_id:
        parser.error("--secret-id (or GITHUB_APP_SECRET) is required unless --no-report")
    region = (parse_qs(urlparse(store_url).query).get("region") or [None])[0]

    try:
        outcome = deploy(bdz=args.bdz.split(), s3=_client("s3", region), store_url=store_url,
                         allow_destructive=os.environ.get(ALLOW_DESTRUCTIVE) == "1")
    except DeployFailed as failed:
        outcome = {"ok": False, "stage": failed.stage, "message": failed.message, "actions": failed.actions,
                   "summary": f"failed at {failed.stage}"}
    print(json.dumps({k: v for k, v in outcome.items() if k != "outcomes"}, default=str))

    code = 0 if outcome["ok"] else 1
    gh = aws = None  # this repository (the deploy status), buldoz-aws (nightly statuses, the streak)
    if not args.no_report:
        try:
            app = report.app_from_secret(args.secret_id, region)
            token = report.installation_token(app, repositories=[args.repo.split("/")[1],
                                                                 args.provider_repo.split("/")[1]])
            gh, aws = report.GitHub(token, args.repo), report.GitHub(token, args.provider_repo)
        except Exception as exc:  # noqa: BLE001 - the deploy result stands; the build goes red
            print(f"GitHub report failed: {exc}", file=sys.stderr)
            code = 1
    skip = None
    if outcome["ok"] and not args.no_nightly and gh and aws and os.environ.get(FORCE_NIGHTLY) != "1":
        try:
            skip = nightly_skip(aws, args.provider, now=datetime.now(UTC), also=[(gh, args.sha)])
        except Exception as exc:  # noqa: BLE001 - when in doubt, test
            print(f"nightly status unknown, running it: {exc}", file=sys.stderr)
    if skip:
        outcome["summary"] = f"{outcome['summary']}; {skip}"
    if gh:
        try:
            print(json.dumps(publish(gh, sha=args.sha, engine=args.engine, url=args.url, outcome=outcome,
                                     provider=args.provider, issues=aws)))
        except Exception as exc:  # noqa: BLE001
            print(f"GitHub report failed: {exc}", file=sys.stderr)
            code = 1
    if skip:
        print(skip)
    elif outcome["ok"] and not args.no_nightly:
        codebuild = _client("codebuild", region)
        try:
            busy = nightly_running(codebuild, args.nightly)
        except Exception as exc:  # noqa: BLE001 - when in doubt, test (as nightly_skip)
            print(f"nightly builds unknown, starting it: {exc}", file=sys.stderr)
            busy = None
        print(busy or f"nightly started: {start_nightly(codebuild, args.nightly, args.provider, args.sha)}")
    return code


if __name__ == "__main__":
    sys.exit(main())

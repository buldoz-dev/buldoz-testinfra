"""Nightly sweep (buldoz-aws docs/plan/m4-real-aws.md § Sweep): destroy
whatever the real-AWS tests left behind, found through Buldoz's own ownership
markers. The sweep itself (stores, stacks, budget, report) is
``shared.sweep``; this module is its AWS owner interface: discovery through
the Resource Groups Tagging API and IAM, what is already being deleted, the
provider's own delete, the nightly project's builds, CodeBuild's timeout.

Every real-AWS test store of a run carries one store id
(``BULDOZ_TEST_STORE_ID``: the buildspec derives it from the build id,
``store_id_for``; default ``buldoznightlytests22222222``, the one id of the runs
before 12-18), so every object a test created is tagged
``buldoz:managed-by=<that id>`` and ``buldoz:stack=<the test's stack>``. The
sweep takes this run's store, and the stores of the project's other builds
once they are over (``--project``, ``finished_runs``): two runs may overlap,
neither sweeps what the other is still using, and a run cut by its timeout is
swept by the next. For each stack found (``--jobs`` at a time):

1. a throwaway project (``buldoz.toml`` + a program declaring only the AWS
   backend) and a SQLite store initialised under the test store id;
2. ``bdz state rebuild``: rows rebuilt from the markers (the program only
   names the backend: ``--no-program`` has no backends to search);
3. ``bdz apply --destroy --yes``: everything rebuilt is deleted;
4. the objects of the rebuild's conflicts are deleted directly, through the
   provider's own delete (KMS: ``ScheduleKeyDeletion``). Two objects claiming
   one address are a conflict rebuild never resolves (engine RB-03): no row,
   nothing for the destroy. The contract kit makes them on purpose
   (``identify_recover``) and by reusing fixed stacks night after night
   (``kit-plan``, ``kit-import``): 9 such objects outlived the sweep of 12-17.

Then the markers are listed again: what is still there is reported as left
over (a provider bug worth an issue). An object already being deleted is not
left over, nor swept again: a KMS key pending deletion keeps its tags for the
7-day window, a secret scheduled for deletion too (``deleting`` in the
report). A call that fails while listing (an AccessDenied) is recorded in
``errors`` and the sweep goes on with what it found. Output: a JSON report on
stdout or ``--out``, read by report.py.

Order in the nightly build (buildspec.yml): this sweep **before** the tests
(``--before-tests``), so the leftovers of earlier runs go while the build
still has time; then the tests; then ``--leftovers``: this run's markers
listed once, no rebuild, no destroy (seconds), so what the tests left is
reported the same night and swept by the next night's run (its store is then
a finished run's); then janitor.py; then report.py. Until 12-28 the sweep ran
after the tests, which take ~29 min of the 45 the builds get
(``OBSERVED_TIMEOUT_MINUTES``): it was left almost no budget, and a stack
stayed "left to the next sweep (time budget)" night after night.

Time budget: each stack takes a rebuild (~3 min on real AWS), and the build
must still have time for the rest (12-16: the sweep ran into CodeBuild's
timeout, nothing was reported). Once ``--budget-seconds`` are spent no stack
is started: those left are reported as ``pending`` (the next night's sweep
picks them up), and a running stack's commands are cut at the budget.
``--before-tests``: ``BEFORE_TESTS_BUDGET``. Default: until ``RESERVE`` +
``JANITOR_RESERVE`` seconds before the build's timeout
(``CODEBUILD_START_TIME`` + ``BULDOZ_NIGHTLY_TIMEOUT_MINUTES``, both set in
CodeBuild: janitor.py may run next, until ``RESERVE``), else
``DEFAULT_BUDGET``; ``--before-tests`` never goes past it either.

Usage::

    python sweep.py --account 123456789012 --region eu-north-1 [--bdz bdz] [--out sweep.json] \
        [--before-tests | --budget-seconds N] [--jobs N] [--project buldoz-nightly-aws] [--store-id ID]
    python sweep.py --leftovers --region eu-north-1 [--out leftovers.json] [--store-id ID]
    python sweep.py --store-id-for "$CODEBUILD_BUILD_ID"   # the run's store id

Uses the ambient AWS credentials (and ``AWS_ENDPOINT_URL`` when set: Floci).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess  # noqa: F401 - sweep.subprocess, for the tests
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # this repository: shared/

from shared import sweep as _sweep  # noqa: E402
from shared.sweep import (  # noqa: E402,F401 - this module's API, as before the move
    DEFAULT_BUDGET,
    JANITOR_RESERVE,
    JOBS,
    RESERVE,
    STACK_TIMEOUT,
    VALID_STACK,
    VALID_STORE,
    Clock,
    Deleter,
    Deleting,
    Finished,
    Runner,
    conflicts_of,
    valid_owner,
)
from shared.sweep import record as _error  # noqa: E402
from shared.sweep import run_command as _run  # noqa: E402

MANAGED_BY = "buldoz:managed-by"
# every nightly run's store id starts so (store_id_for), the store of the runs
# before 12-18 (buldoznightlytests22222222) included
RUN_PREFIX = "buldoznightly"
LEGACY_STORE_ID = "buldoznightlytests22222222"
STACK = "buldoz:stack"
ROLE_PATH = "/buldoz-test/"
# test-infra's own roles share the path; they are never a test stack (and the
# runner may only read them: policies.py, HandsOffTheInfrastructure)
INFRA_ROLES = "buldoz-nightly-"
# JOBS (shared.sweep): 12-17, 6 stacks of ~3 min each left to the next night by the budget

PROGRAM = '''from buldoz import Config
from buldoz.providers import aws

aws_config = Config("aws")
aws.Provider("default", region=aws_config.require("region"), account=aws_config.require("account"))
'''

TOML = '''[project]
name = "nightly-sweep"
entry = "main.py"
stack = "{stack}"

[config]
"aws:region" = "{region}"
"aws:account" = "{account}"

[store]
url = "sqlite:.buldoz/state.db"

[registries]
aws = {{ path = "{bundle}" }}

[providers]
# pass_env: a `command` provider gets only what it is given (engine 13 § Provider
# environment); AWS_* carries CodeBuild's container credentials and the region
aws = {{ command = ["python", "-m", "buldoz_aws.provider"], pass_env = ["AWS_*"] }}
'''


def _tags(raw: Iterable[dict[str, str]]) -> dict[str, str]:
    return {t["Key"]: t["Value"] for t in raw}


def store_id_for(build_id: str) -> str:
    """The store id of one nightly build (``BULDOZ_TEST_STORE_ID``, set by the
    buildspec from ``CODEBUILD_BUILD_ID``): ``RUN_PREFIX`` + 13 base32
    characters of the build id's SHA-256, 26 of a-z/2-7 as the engine wants. Each
    run tags its objects with its own id, so two runs never sweep each other's."""
    return _sweep.store_id_for(build_id, RUN_PREFIX)


def _discover(tagging: Any, iam: Any, accept: Callable[[str], bool], values: list[str] | None,
              errors: list[dict[str, str]]) -> dict[tuple[str, str], list[str]]:
    """``{(store id, stack): [arn, …]}`` of every object whose managed-by marker
    ``accept`` takes: regional objects through the Resource Groups Tagging API
    (filtered on ``values`` there when given), IAM roles (global, not in the
    regional API) under the test role path. A failed call is appended to
    ``errors`` (a list that ends early, a role skipped), never raised."""
    found: dict[tuple[str, str], list[str]] = {}
    token = ""
    while True:
        kwargs: dict[str, Any] = {"TagFilters": [{"Key": MANAGED_BY, **({"Values": values} if values else {})}]}
        if token:
            kwargs["PaginationToken"] = token
        try:
            page = tagging.get_resources(**kwargs)
        except Exception as exc:  # noqa: BLE001 - recorded, the rest still swept
            _error(errors, "tag:GetResources", exc)
            break
        for item in page.get("ResourceTagMappingList", []):
            tags = _tags(item.get("Tags", []))
            if tags.get(STACK) and accept(tags.get(MANAGED_BY, "")):
                if not valid_owner(tags[MANAGED_BY], tags[STACK]):
                    _error(errors, "invalid markers", ValueError(f"{tags[MANAGED_BY]!r}/{tags[STACK]!r}"), item["ResourceARN"])
                    continue
                found.setdefault((tags[MANAGED_BY], tags[STACK]), []).append(item["ResourceARN"])
        token = page.get("PaginationToken") or ""
        if not token:
            break
    marker = ""
    while True:
        kwargs = {"PathPrefix": ROLE_PATH}
        if marker:
            kwargs["Marker"] = marker
        try:
            page = iam.list_roles(**kwargs)
        except Exception as exc:  # noqa: BLE001
            _error(errors, "iam:ListRoles", exc)
            break
        for role in page.get("Roles", []):
            if role["RoleName"].startswith(INFRA_ROLES):
                continue
            try:
                tags = _tags(iam.list_role_tags(RoleName=role["RoleName"]).get("Tags", []))
            except Exception as exc:  # noqa: BLE001
                _error(errors, "iam:ListRoleTags", exc, role["RoleName"])
                continue
            if tags.get(STACK) and accept(tags.get(MANAGED_BY, "")):
                if not valid_owner(tags[MANAGED_BY], tags[STACK]):
                    _error(errors, "invalid markers", ValueError(f"{tags[MANAGED_BY]!r}/{tags[STACK]!r}"), role["Arn"])
                    continue
                found.setdefault((tags[MANAGED_BY], tags[STACK]), []).append(role["Arn"])
        marker = page.get("Marker") or ""
        if not page.get("IsTruncated"):
            break
    return {key: sorted(arns) for key, arns in sorted(found.items())}


def discover(tagging: Any, iam: Any, store_id: str,
             errors: list[dict[str, str]] | None = None) -> dict[str, list[str]]:
    """``{stack: [arn, …]}`` of every object marked as managed by ``store_id``
    (``_discover``: a failed call is appended to ``errors``, never raised)."""
    found = _discover(tagging, iam, lambda s: s == store_id, [store_id], [] if errors is None else errors)
    return {stack: arns for (_, stack), arns in found.items()}


def build_states(codebuild: Any, project: str, errors: list[dict[str, str]],
                 recent: int = 25) -> dict[str, str] | None:
    """``{store id: build status}`` of ``project``'s ``recent`` latest builds
    (newest first: an unfinished build is among them, the project's timeout is
    90 min); None when the calls fail (recorded)."""
    try:
        ids = codebuild.list_builds_for_project(projectName=project, sortOrder="DESCENDING").get("ids", [])[:recent]
        builds = codebuild.batch_get_builds(ids=ids).get("builds", []) if ids else []
    except Exception as exc:  # noqa: BLE001 - recorded: the caller decides what an unknown means
        _error(errors, "codebuild:BatchGetBuilds", exc, project)
        return None
    return {store_id_for(b["id"]): b.get("buildStatus", "") for b in builds}


def running_stores(codebuild: Any, project: str, errors: list[dict[str, str]], recent: int = 25) -> set[str] | None:
    """The store ids of ``project``'s builds still ``IN_PROGRESS`` (``build_states``)."""
    states = build_states(codebuild, project, errors, recent)
    return None if states is None else {store for store, status in states.items() if status == "IN_PROGRESS"}


def finished_runs(codebuild: Any, project: str, errors: list[dict[str, str]]) -> Finished:
    """``Finished`` for the stores of ``project``'s builds: a store is finished
    when its build is among the recent ones and no longer ``IN_PROGRESS``, and
    the single store of the runs before 12-18 (``LEGACY_STORE_ID``). A store
    of no known build is not: it may be a build started after this call (code
    review of 12-17), or one older than the recent builds (the janitor's).
    Unknown (a failed call): every other store is unfinished, only this run's
    objects are swept."""
    return _sweep.finished_from(build_states(codebuild, project, errors), always=(LEGACY_STORE_ID,))


# the states of an object already being deleted, per ARN namespace (what the Tagging API still lists)
KMS_DELETING = frozenset({"PendingDeletion", "PendingReplicaDeletion"})


# error codes that say the object is not there (any "…NotFound" too)
GONE_CODES = frozenset({"NotFoundException", "ResourceNotFoundException", "NoSuchEntity", "NoSuchBucket", "404",
                        "NotFound", "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist",
                        "DBClusterNotFoundFault"})

# EC2 ARN resource kind → the describe call and its id list parameter (an id it no
# longer knows answers ``Invalid…ID.NotFound``). Interim, until the provider
# publishes its types' direct reads (docs/plan/aws-runner-permissions-from-buldoz-aws.md).
EC2_READS = {
    "vpc": ("describe_vpcs", "VpcIds"), "subnet": ("describe_subnets", "SubnetIds"),
    "security-group": ("describe_security_groups", "GroupIds"),
    "internet-gateway": ("describe_internet_gateways", "InternetGatewayIds"),  # batch A1
    "route-table": ("describe_route_tables", "RouteTableIds"),
    "elastic-ip": ("describe_addresses", "AllocationIds"),
    "key-pair": ("describe_key_pairs", "KeyPairIds"),
    "launch-template": ("describe_launch_templates", "LaunchTemplateIds"),
    "network-acl": ("describe_network_acls", "NetworkAclIds"),  # batch G1
}


def _gone(code: str | None) -> bool:
    return bool(code) and (code in GONE_CODES or code.endswith(".NotFound"))


def _missing(clients: Callable[[str], Any], arn: str) -> bool:
    """Whether a direct read says ``arn`` no longer exists (raises when the read
    fails otherwise). The Tagging API's index lags deletes by minutes: what it
    lists after a destroy is checked here before it counts as left over."""
    parts = arn.split(":", 5)
    service, resource = parts[2], parts[5] if len(parts) > 5 else ""
    split = re.match(r"([^/:]*)[/:](.*)", resource)  # vpc/vpc-1, log-group:/name:*, function:name
    kind, name = split.groups() if split else ("", resource)
    if service == "sqs":
        clients("sqs").get_queue_url(QueueName=resource, QueueOwnerAWSAccountId=parts[4])
    elif service == "sns":
        clients("sns").get_topic_attributes(TopicArn=arn)
    elif service == "s3":
        clients("s3").head_bucket(Bucket=resource)
    elif service == "ec2" and kind == "vpc-endpoint":
        # a deleted endpoint stays listed for a while, State 'deleted' (batch A1, 12-25)
        listed = clients("ec2").describe_vpc_endpoints(VpcEndpointIds=[name]).get("VpcEndpoints", [])
        return all(e.get("State", "").lower() in ("deleting", "deleted") for e in listed)
    elif service == "ec2" and kind in EC2_READS:
        call, key = EC2_READS[kind]
        getattr(clients("ec2"), call)(**{key: [name]})
    elif service == "rds" and kind == "cluster":  # DocumentDB clusters (batch G1)
        listed = clients("rds").describe_db_clusters(DBClusterIdentifier=name).get("DBClusters", [])
        return all(c.get("Status") == "deleting" for c in listed)
    elif service == "iam" and kind in ("user", "group"):  # batch G1
        call = {"user": ("get_user", "UserName"), "group": ("get_group", "GroupName")}[kind]
        getattr(clients("iam"), call[0])(**{call[1]: resource.rsplit("/", 1)[1]})
    elif service == "logs" and kind == "log-group":
        group = name.removesuffix(":*")
        listed = clients("logs").describe_log_groups(logGroupNamePrefix=group).get("logGroups", [])
        return not any(g.get("logGroupName") == group for g in listed)
    elif service == "lambda" and kind == "function":
        clients("lambda").get_function(FunctionName=arn)
    elif service == "lambda" and kind == "event-source-mapping":
        state = clients("lambda").get_event_source_mapping(UUID=name).get("State")
        return state == "Deleting"
    elif service == "codebuild" and kind == "project":
        return bool(clients("codebuild").batch_get_projects(names=[name]).get("projectsNotFound"))
    elif service == "iam" and kind == "role":
        clients("iam").get_role(RoleName=resource.rsplit("/", 1)[1])
    return False  # read and found, or a type without a direct read here: it counts


def being_deleted(clients: Callable[[str], Any], errors: list[dict[str, str]]) -> Deleting:
    """``Deleting`` from ``clients(service)``: a KMS key pending deletion, a
    secret scheduled for deletion, a mapping being deleted, or an object a
    direct read no longer finds (``_missing``: the Tagging API lists deleted
    objects for minutes, code review of 12-17). A failed call is recorded and
    answers False (the object is then swept, or reported, as any other)."""
    def check(arn: str) -> bool:
        namespace = arn.split(":")[2] if arn.count(":") >= 5 else ""
        try:
            if namespace == "kms":
                return clients("kms").describe_key(KeyId=arn)["KeyMetadata"]["KeyState"] in KMS_DELETING
            if namespace == "secretsmanager":
                return "DeletedDate" in clients("secretsmanager").describe_secret(SecretId=arn)
            return bool(namespace) and _missing(clients, arn)
        except Exception as exc:  # noqa: BLE001 - recorded, the object counts as live
            code = getattr(exc, "response", {}).get("Error", {}).get("Code")
            if _gone(code):
                return True
            _error(errors, f"{namespace}:Describe", exc, arn)
        return False

    return check


# 12-16: the project said 60 minutes, yet both nightly builds ran with a 45-minute
# timeout (batch-get-builds: timeoutInMinutes 45) and timed out at 2,695 s. Cause
# unknown; until a build shows the project's value, the budget never assumes more.
OBSERVED_TIMEOUT_MINUTES = 45.0


# The sweep runs before the tests (module docstring), which are not budgeted: it gets at
# most this much. The build gets 45 min (OBSERVED_TIMEOUT_MINUTES); the checkout takes
# ~15 s, the tests 27.5-29.5 min (12-25..12-28, on 4 workers as on 8). A sweep that spends
# all 10 min ends the tests ~40 min in: the janitor (until RESERVE before the timeout) then
# has no time and is skipped (status pending, not red), report.py still has ~5 min. A
# usual night has a stack or two to sweep, ~3 min each, JOBS at a time: the janitor keeps
# ~7 min. What 10 min cannot reach is pending, for the next night (the status is pending
# too, so the deploy does not skip that night).
BEFORE_TESTS_BUDGET = 600.0


def default_budget(env: Mapping[str, str], now: float, reserve: float = RESERVE) -> float:
    """Seconds a step may spend: until ``reserve`` before the CodeBuild
    build's timeout (the project's, capped at ``OBSERVED_TIMEOUT_MINUTES``)
    when the build says when it started and how long it may run, else
    ``DEFAULT_BUDGET``. Never negative. The sweep keeps ``JANITOR_RESERVE``
    more for janitor.py, which stops at ``RESERVE``."""
    try:
        started = float(env["CODEBUILD_START_TIME"]) / 1000  # epoch milliseconds
        timeout = min(float(env["BULDOZ_NIGHTLY_TIMEOUT_MINUTES"]), OBSERVED_TIMEOUT_MINUTES)
    except (KeyError, ValueError):
        return DEFAULT_BUDGET
    return _sweep.budget_until(started, timeout, now, reserve)


def project_files(stack: str, *, account: str, region: str, bundle: str) -> dict[str, str]:
    """The throwaway project of one stack: a program declaring only the AWS backend."""
    return {"main.py": PROGRAM,
            "buldoz.toml": TOML.format(stack=stack, region=region, account=account, bundle=bundle)}


def sweep_stack(stack: str, *, store_id: str, account: str, region: str, bundle: str, bdz: list[str],
                workdir: Path, run: Runner = _run, deadline: float | None = None,
                clock: Clock = time.monotonic, delete: Deleter | None = None) -> dict[str, Any]:
    """Rebuild ``stack`` from its markers into a throwaway store, then destroy it,
    then ``delete`` the objects of the rebuild's conflicts (``shared.sweep.sweep_stack``)."""
    return _sweep.sweep_stack(stack, store_id=store_id, bdz=bdz, workdir=workdir, run=run, deadline=deadline,
                              clock=clock, delete=delete,
                              files=project_files(stack, account=account, region=region, bundle=bundle))


def sweep(*, tagging: Any, iam: Any, store_id: str, account: str, region: str, bundle: str, bdz: list[str],
          run: Runner = _run, workdir: Path | None = None, budget: float | None = None,
          clock: Clock = time.monotonic, delete: Deleter | None = None,
          deleting: Callable[[list[dict[str, str]]], Deleting] | None = None,
          finished: Callable[[list[dict[str, str]]], Finished] | None = None, jobs: int = 1) -> dict[str, Any]:
    """``shared.sweep.sweep`` with the tagging API and IAM as the owners'
    listing, the nightly stores (``RUN_PREFIX``) as the other runs'."""
    return _sweep.sweep(discover=lambda accept, values, errors: _discover(tagging, iam, accept, values, errors),
                        store_id=store_id, bdz=bdz, run_prefix=RUN_PREFIX, run=run, workdir=workdir,
                        budget=budget, clock=clock, delete=delete, deleting=deleting, finished=finished,
                        jobs=jobs,
                        files=lambda stack: project_files(stack, account=account, region=region, bundle=bundle))


def leftovers(*, tagging: Any, iam: Any, store_id: str,
              deleting: Callable[[list[dict[str, str]]], Deleting] | None = None) -> dict[str, Any]:
    """What this run's tests left (``shared.sweep.leftovers``): ``store_id``'s
    markers through the tagging API and IAM, listed once, nothing destroyed."""
    return _sweep.leftovers(discover=lambda accept, values, errors: _discover(tagging, iam, accept, values, errors),
                            store_id=store_id, deleting=deleting)


def provider_delete(bundle: str, region: str) -> Deleter:
    """``Deleter`` through the AWS provider's own delete (native driver or Cloud
    Control, polled to the end), with the ambient credentials: what the engine
    would call for that object's row. NotFound (or a KMS key already pending
    deletion) is ``gone``. The provider (buldoz-aws's environment) is imported
    and the bundle read at the first delete only."""
    opened: list[tuple[Any, Any]] = []

    def delete(pid: str) -> str:
        from buldoz_aws.cloud import AwsCloud, identifier_from_pid
        from buldoz_provider.errors import CloudError
        from buldoz_provider.registry import Registry

        if not opened:
            registry = Registry(Path(bundle))
            opened.append((registry, AwsCloud(registry)))
        registry, cloud = opened[0]
        _, partition, account, _region, local, _ = pid.split("/", 5)
        type_name = "aws:" + local
        instance = {"partition": partition, "account": account, "region": region}
        try:
            result = cloud.cloud("delete", instance=instance, type=type_name,
                                 identifier=identifier_from_pid(registry.types[type_name], pid))
            deadline = time.monotonic() + STACK_TIMEOUT
            while "pending" in result and time.monotonic() < deadline:  # Cloud Control
                time.sleep(2.0)
                result = cloud.cloud("poll", token=result["pending"]["token"])
        except CloudError as exc:
            if exc.error_class == "NotFound":
                return "gone"
            raise
        if "pending" in result:
            raise TimeoutError(f"{pid}: delete still in progress after {STACK_TIMEOUT:.0f} s")
        return "deleted"

    return delete


def _deleting(region: str) -> Callable[[list[dict[str, str]]], Deleting]:
    import botocore.session

    session = botocore.session.Session()
    made: dict[str, Any] = {}

    def client(service: str) -> Any:
        if service not in made:
            made[service] = session.create_client(service, region_name=region)
        return made[service]

    return lambda errors: being_deleted(client, errors)


def _clients(region: str) -> tuple[Any, Any]:
    import botocore.session

    session = botocore.session.Session()
    return session.create_client("resourcegroupstaggingapi", region_name=region), \
        session.create_client("iam", region_name=region)


def codebuild_client(region: str) -> Any:
    import botocore.session

    return botocore.session.Session().create_client("codebuild", region_name=region)


def _finished(region: str, project: str) -> Callable[[list[dict[str, str]]], Finished]:
    return lambda errors: finished_runs(codebuild_client(region), project, errors)


def _write(report: Mapping[str, Any], out: str | None) -> None:
    text = json.dumps(report, indent=2, sort_keys=True)
    if out:
        Path(out).write_text(text + "\n", "utf-8")
    else:
        print(text)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--account")
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"))
    parser.add_argument("--store-id", default=os.environ.get("BULDOZ_TEST_STORE_ID", LEGACY_STORE_ID),
                        help="this run's store id (default: BULDOZ_TEST_STORE_ID)")
    parser.add_argument("--store-id-for", metavar="BUILD_ID",
                        help="print the store id of this CodeBuild build id (store_id_for) and exit")
    parser.add_argument("--project", default=os.environ.get("CODEBUILD_BUILD_ID", "").partition(":")[0] or None,
                        help="also sweep the stores of this CodeBuild project's finished builds "
                             "(default: the project of CODEBUILD_BUILD_ID; none: this run's store only)")
    parser.add_argument("--jobs", type=int, default=JOBS, help=f"stacks swept at a time (default {JOBS})")
    parser.add_argument("--bdz", default="bdz", help="the bdz command (split on spaces)")
    parser.add_argument("--bundle", help="AWS registry bundle (default: the installed buldoz_aws one)")
    parser.add_argument("--out", help="write the JSON report here (default stdout)")
    when = parser.add_mutually_exclusive_group()
    when.add_argument("--budget-seconds", type=float,
                      help=f"stop starting stacks after this long (default: {RESERVE + JANITOR_RESERVE:.0f} s "
                           f"before the CodeBuild build's timeout, else {DEFAULT_BUDGET:.0f} s)")
    when.add_argument("--before-tests", action="store_true",
                      help=f"the sweep before the tests: a budget of {BEFORE_TESTS_BUDGET:.0f} s at most")
    when.add_argument("--leftovers", action="store_true",
                      help="list this run's markers only (what its tests left), no rebuild, no destroy")
    args = parser.parse_args(argv)
    if args.store_id_for:
        print(store_id_for(args.store_id_for))
        return 0
    if args.leftovers:
        if not args.region:
            parser.error("--region (or AWS_REGION) is required")
        tagging, iam = _clients(args.region)
        listed = leftovers(tagging=tagging, iam=iam, store_id=args.store_id, deleting=_deleting(args.region))
        _write(listed, args.out)
        # leftovers are no failure (report.py lists them, the next night sweeps them); a failed listing is
        return _sweep.leftovers_exit_code(listed)
    if not args.account or not args.region:
        parser.error("--account and --region (or AWS_REGION) are required")
    budget = args.budget_seconds if args.budget_seconds is not None \
        else default_budget(os.environ, time.time(), reserve=RESERVE + JANITOR_RESERVE)
    if args.before_tests:
        budget = min(budget, BEFORE_TESTS_BUDGET)
    bundle = args.bundle
    if not bundle:
        from buldoz_aws.provider import BUNDLE

        bundle = str(BUNDLE)
    tagging, iam = _clients(args.region)
    report = sweep(tagging=tagging, iam=iam, store_id=args.store_id, account=args.account, region=args.region,
                   bundle=bundle, bdz=args.bdz.split(), budget=budget, delete=provider_delete(bundle, args.region),
                   deleting=_deleting(args.region), jobs=args.jobs,
                   finished=_finished(args.region, args.project) if args.project else None)
    _write(report, args.out)
    # pending stacks (time budget) are not a failure: the next night sweeps them
    return _sweep.exit_code(report)


if __name__ == "__main__":
    sys.exit(main())

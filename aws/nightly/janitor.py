"""Nightly janitor (buldoz-aws docs/plan/m4-real-aws.md § Cleanup layers):
aws-nuke removes what the real-AWS tests left in the test account, whatever
Buldoz knows of it. The wrapper (download, log, dry run → guard → approved-only
real run, time budget) is ``shared.nuke``; this module is its AWS part: the
types, filters, guard, command line and benign error lines of aws-nuke.

Three layers clean the account, each independent of the one before:

1. each test's own teardown (``bdz apply --destroy``);
2. sweep.py: rebuild from the ownership tags, then destroy (Buldoz's own
   model, so it also tests ``state rebuild``); it runs before the tests, on
   what earlier runs left, so this janitor (after the tests) is the first to
   reach what tonight's tests leave, and the next night's sweep the second;
3. this janitor: aws-nuke (pinned in aws-nuke.toml) deletes every object of
   the types the runner may create (``TYPES``, in the test region and global
   IAM) but what the filters keep. It needs no tag and no Buldoz, so leftovers
   go even when the engine is broken or a create never got its tags. KMS keys
   are listed one night a week only (``WEEKLY``: aws-nuke reads every key of
   the account, the hundreds pending deletion included, to remove none).

The filters (``nuke_config``) keep an object when either holds:

- **scope**: the runner may not delete it anyway (policies.py: names without
  the test prefix, IAM outside the test path); aws-nuke would only fail on it;
- **allowlist** (``PROTECTED``): the bootstrap (name prefix
  ``buldoz-bootstrap``, CloudFormation's stack tag), test-infra (its exact
  names, ``policies.INFRA_NAMES``, and its Buldoz tags), the account's own roles (Organizations,
  SSO, AWS-managed paths, the console's CloudFormation role manager), the
  console's ``cf-templates-`` bucket, the default VPC, AWS-managed and
  already-deleted keys.

The scope alone would keep the bootstrap and the account's roles, the
allowlist alone all of them: either can be wrong without losing anything.
Before deleting, ``guard`` checks the dry run's list once more in plain
Python, independently of aws-nuke's filter engine, and refuses the run if it
names anything protected, or more than ``MAX_REMOVALS`` objects.

Runs: a dry run (the list, in the log and in the report), then the real run.
The account must be the only one in the config (aws-nuke refuses any other);
it has no alias, so the alias check is bypassed for that account only
(``--no-alias-check`` + ``bypass-alias-check-accounts``).

Time budget: ``sweep.default_budget``: until ``sweep.RESERVE`` before the
build's timeout, from the build's start time, whatever ran before (the sweep
before the tests spends at most ``sweep.BEFORE_TESTS_BUDGET``; a sweep run
right before this janitor keeps it ``sweep.JANITOR_RESERVE``). Too little left
(``MIN_BUDGET``): not run, reported as pending, not red; a run cut at the
budget: what it did not finish is reported, not red.

Output: a JSON report (``--out``) read by report.py: what was removed, what
failed (red), errors aws-nuke logged (red, but the ``BENIGN`` ones, listed as
warnings: the ceiling's denials on the bootstrap, a queue just deleted).

Usage::

    python janitor.py --account 123456789012 --region eu-north-1 --out janitor.json \\
        [--work DIR] [--nuke PATH] [--budget-seconds N] [--dry-run-only] [--all-types]

Uses the ambient AWS credentials (the CodeBuild role). ``--endpoint`` (a local
Floci URL only) points aws-nuke at an emulator, for the tests.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import sweep  # also puts this repository's root (shared/) on the path

try:
    import policies
except ModuleNotFoundError:  # run as a script: aws/ is not on the path (the tests put it there)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import policies

from shared import nuke as _nuke  # noqa: E402
from shared.nuke import (  # noqa: E402,F401 - this module's API, as before the move
    DONE,
    LOG_ERRORS,
    MAX_REMOVALS,
    MIN_BUDGET,
    REMOVE,
    Clock,
    JanitorError,
    Opener,
    Runner,
    failed,
    parse,
)
from shared.nuke import by_type as _by_type  # noqa: E402,F401
from shared.nuke import one_line as _one_line  # noqa: E402,F401
from shared.nuke import open_url as _open  # noqa: E402
from shared.nuke import run_command as _run  # noqa: E402

PIN = Path(__file__).with_name("aws-nuke.toml")
RELEASES = "https://github.com/ekristen/aws-nuke/releases/download"

BOOTSTRAP = "buldoz-bootstrap"  # name prefix of every bootstrap resource, and its stack (bootstrap.cfn.yaml)
GITHUB_OIDC = "token.actions.githubusercontent.com"  # the bootstrap's OIDC provider (BatchStarterRole)
TEST_INFRA_STACK = "test-infra"  # the Buldoz stack (main.py), tag buldoz:stack
MANAGED_BY = "buldoz:managed-by"
TEST_INFRA_STORE = "m2gza2chktjdn7z6vmuvdztsad"  # its store id, tag buldoz:managed-by (deploy/deploy.py STORE_ID)
# aws-nuke refuses a config without a blocklist. No real account has this id; the guard
# that matters is that ``accounts`` names the test account alone.
BLOCKLIST = ["000000000000"]
# MAX_REMOVALS, MIN_BUDGET: shared.nuke
MAX_WAIT_RETRIES = 60  # passes (5 s apart) without progress before aws-nuke gives up on a waiting object

# aws-nuke resource types, by the runner statement (policies.py) whose objects they
# remove: what the runner may create is what the tests can leave. Cloud Control goes
# through the same service permissions, so it adds no type. A new type under test
# needs its line here (test_janitor.py checks every write statement has one).
TYPES_BY_STATEMENT = {
    "Ec2UnderTest": ["EC2VPC", "EC2Subnet", "EC2SecurityGroup"],
    "KeysUnderTest": ["KMSKey"],
    "TopicsUnderTest": ["SNSTopic"],
    "QueuesUnderTest": ["SQSQueue"],
    "BucketsUnderTest": ["S3Bucket"],
    "RolesUnderTest": ["IAMRole"],
    "TestIamRolePolicies": ["IAMRolePolicyAttachment", "IAMRolePolicy"],
    "TestIamPolicies": ["IAMPolicy"],
    "LogGroupsUnderTest": ["CloudWatchLogsLogGroup"],
    "SecretsUnderTest": ["SecretsManagerSecret"],
    "ProjectsUnderTest": ["CodeBuildProject"],
    "SchedulesUnderTest": ["SchedulerSchedule"],
    "BudgetsUnderTest": ["BudgetsBudget"],
    "FunctionsUnderTest": ["LambdaFunction"],  # a function's permissions go with it
    "MappingsUnderTest": ["LambdaEventSourceMapping"],
    # Phase A (policies.py runner_net_policy; routes and route table associations go with
    # their table, listeners with their load balancer: aws-nuke has no type of their own)
    "Ec2NetworkingUnderTest": ["EC2InternetGateway", "EC2InternetGatewayAttachment", "EC2RouteTable",
                               "EC2Address", "EC2VPCEndpoint", "EC2KeyPair", "EC2LaunchTemplate"],
    "Ec2InstancesUnderTest": ["EC2Instance"],
    "NatGatewaysUnderTest": ["EC2NATGateway"],
    "AutoScalingUnderTest": ["AutoScalingGroup"],  # lifecycle hooks go with the group
    "ElbUnderTest": ["ELBv2", "ELBv2TargetGroup", "ELBv2ListenerRule"],
    # Phase A (runner_svc_policy; an API's resources, methods, stages, routes and
    # deployments go with the API)
    "InstanceProfilesUnderTest": ["IAMInstanceProfile", "IAMInstanceProfileRole"],
    "OidcProvidersUnderTest": ["IAMOpenIDConnectProvider"],
    "AliasesUnderTest": ["KMSAlias"],
    "ParametersUnderTest": ["SSMParameter"],
    "SubscriptionsUnderTest": ["SNSSubscription"],
    "RulesUnderTest": ["CloudWatchEventsRule", "CloudWatchEventsTarget"],
    "AlarmsUnderTest": ["CloudWatchAlarm"],
    "RepositoriesUnderTest": ["ECRRepository"],
    "TablesUnderTest": ["DynamoDBTable"],
    "EcsUnderTest": ["ECSCluster", "ECSService", "ECSTaskDefinition"],
    "ApisUnderTest": ["APIGatewayRestAPI", "APIGatewayV2API"],
    # Phase A (runner_edge_policy)
    "ZonesUnderTest": ["Route53HostedZone", "Route53ResourceRecordSet"],
    "CertificatesUnderTest": ["ACMCertificate"],
    "CloudFrontUnderTest": ["CloudFrontDistribution", "CloudFrontOriginAccessControl"],
    "CognitoUnderTest": ["CognitoUserPool", "CognitoUserPoolClient"],
    "RdsUnderTest": ["RDSInstance", "RDSDBSubnetGroup"],
    "EksUnderTest": ["EKSCluster", "EKSNodegroup"],
    # G1 (runner_native_policy). A user goes after its keys, inline and attached policies and
    # memberships (aws-nuke's DependsOn, and its passes for the inline ones); a group after its
    # policies and memberships. Login profiles cannot exist (the ceiling). A rule set takes its
    # rules with it; an entry goes with its network ACL.
    "UsersUnderTest": ["IAMUserAccessKey", "IAMUserPolicy", "IAMUserPolicyAttachment", "IAMUser"],
    "GroupsUnderTest": ["IAMUserGroupAttachment", "IAMGroupPolicy", "IAMGroupPolicyAttachment", "IAMGroup"],
    "ReceiptRulesUnderTest": ["SESReceiptRuleSet"],
    "NetworkAclsUnderTest": ["EC2NetworkACL"],
    "DocDbClustersUnderTest": ["DocDBCluster"],
}
TYPES = [t for types in TYPES_BY_STATEMENT.values() for t in types]

# Types the janitor lists on one night a week only (``WEEKLY_DAY``, UTC; any night with
# ``--all-types``), with why. The other nights they are not in aws-nuke's config at all.
WEEKLY = {
    # aws-nuke's KMSKey lister (v3.69.1) reads every key of the account, DescribeKey,
    # ListResourceTags, ListAliases and ListGrants each, before its filter drops the keys
    # pending deletion: the tests' keys wait 7 days in that state, ~600 on 12-25, so ~2,460
    # calls a night, for no key removed since 12-17 (CloudTrail: the janitor's last
    # ScheduleKeyDeletion). Every key the tests make carries its Buldoz markers from its
    # CreateKey: the tests' teardown, then the sweep (tag index, provider delete) remove
    # them. The weekly pass is the net for what the sweep cannot see: a key of a store
    # older than the builds it looks at (sweep.build_states), one a broken engine left, an
    # untagged one. Such a key costs ~$1 a month until that night.
    "KMSKey": "reads every key of the account, the ones pending deletion included",
}
WEEKLY_DAY = 6  # Sunday (datetime.weekday), UTC


def types_for(day: dt.date, all_types: bool = False) -> list[str]:
    """The aws-nuke types of the night of ``day``: ``TYPES``, but the ``WEEKLY``
    ones on any day other than ``WEEKLY_DAY`` (unless ``all_types``)."""
    if all_types or day.weekday() == WEEKLY_DAY:
        return list(TYPES)
    return [t for t in TYPES if t not in WEEKLY]

# aws-nuke's property holding the object's name, for the types the runner may only
# touch on names carrying the test prefix (policies.py: *bdzt* resources). None: the
# resource publishes no name property (v3.69.1), so the filter and the guard read the
# object's name as aws-nuke prints it (a filter without "property": the legacy string).
# Where the ARN is the only property carrying the name, the ARN (an ECS service's and an
# EKS nodegroup's ARN carry their cluster's name; a listener rule's its load balancer's;
# a subscription's its topic's). Route 53 is here although zone ids are not prefix-bound
# (policies.py ZonesUnderTest): zone and record names are, and the scope filter is what
# keeps the delegated validation subdomain's zone and records (no prefix in the name).
NAME = {"SQSQueue": "QueueURL", "SNSTopic": "TopicARN", "S3Bucket": "Name", "CloudWatchLogsLogGroup": "Name",
        "SecretsManagerSecret": "Name", "CodeBuildProject": "ProjectName", "SchedulerSchedule": "Name",
        "BudgetsBudget": "Name", "LambdaFunction": "Name",
        "LambdaEventSourceMapping": "FunctionArn",  # a mapping has no name: the function it feeds
        "AutoScalingGroup": "Name", "ELBv2": "Name", "ELBv2TargetGroup": "ARN",
        "ELBv2ListenerRule": "LoadBalancerName", "KMSAlias": "Name", "SSMParameter": "Name",
        "SNSSubscription": "TopicARN", "CloudWatchEventsRule": "Name", "CloudWatchEventsTarget": "Name",
        "CloudWatchAlarm": "Name", "ECRRepository": None, "DynamoDBTable": "Name",
        "ECSCluster": "ARN", "ECSService": "ServiceARN", "ECSTaskDefinition": "Name",
        "Route53HostedZone": "Name", "Route53ResourceRecordSet": "HostedZoneName",
        "RDSInstance": "Identifier", "RDSDBSubnetGroup": "Name",
        "EKSCluster": "Name", "EKSNodegroup": "Cluster", "IAMOpenIDConnectProvider": "Arn",
        # G1. A key, a user's policy attachment: the user's name; a membership: the group's
        # (RemoveUserFromGroup is the group's action); inline policies and rule sets publish no
        # property (v3.69.1): "<user|group> -> <policy>", the set's name.
        "IAMUser": "Name", "IAMUserAccessKey": "UserName", "IAMUserPolicy": None,
        "IAMUserPolicyAttachment": "UserName", "IAMUserGroupAttachment": "GroupName", "IAMGroup": "Name",
        "IAMGroupPolicy": None, "IAMGroupPolicyAttachment": "GroupName", "SESReceiptRuleSet": None,
        "DocDBCluster": "ID"}
# IAM: the object's path (the runner writes under ROLE_PATH only) and its role's name.
PATH = {"IAMRole": "Path", "IAMPolicy": "Path", "IAMRolePolicyAttachment": "RolePath", "IAMRolePolicy": "role:Path",
        "IAMInstanceProfile": "Path", "IAMInstanceProfileRole": "role:Path", "IAMUser": "Path", "IAMGroup": "Path"}
ROLE_NAME = {"IAMRole": "Name", "IAMRolePolicyAttachment": "RoleName", "IAMRolePolicy": "role:RoleName",
             "IAMInstanceProfile": "Name", "IAMInstanceProfileRole": "InstanceRole"}

# The account's own roles (project account in an Organization, console sign-in,
# AWS services): kept by path and by name.
ACCOUNT_ROLE_PATHS = ["/aws-service-role/", "/aws-reserved/", "/managed/", "/service-role/"]
ACCOUNT_ROLES = ["AccountFullAccessRole", "OrganizationAccountAccessRole", "AWSManagedAccountManagementAccessRole",
                 "AWSManagedAdvancedFeaturesActivationRole"]
ACCOUNT_ROLE_PREFIXES = ["AWSReservedSSO_", "AWSReservedSSM_", "AWSServiceRoleFor",
                         "CloudFormationRoleManager-"]  # the console's prefilled role (bootstrap stack creation)
# aws-nuke's per-type settings. IAMUser: delete the user with its boundary on; aws-nuke would
# first remove it (DeleteUserPermissionsBoundary), which the ceiling's BoundariesStay denies.
SETTINGS = {"IAMUser": {"IgnorePermissionBoundary": True}}
# Tags of what must stay: CloudFormation's on the bootstrap's objects, Buldoz's on test-infra's.
PROTECTED_TAGS = {"aws:cloudformation:stack-name": BOOTSTRAP, "buldoz:stack": TEST_INFRA_STACK,
                  "buldoz:managed-by": TEST_INFRA_STORE}


def _keep(prop: str | None, value: str, kind: str = "exact", invert: bool = False) -> dict[str, Any]:
    """One aws-nuke filter: the object is kept when it matches (or, inverted, when it
    does not). ``prop`` None: no "property", so aws-nuke matches the object's name (the
    legacy string) instead."""
    return {**({"property": prop} if prop else {}), "type": kind, "value": value,
            **({"invert": True} if invert else {})}


def scope_filters() -> dict[str, list[dict[str, Any]]]:
    """Keep what the runner may not delete (policies.py): the janitor's reach is the tests'."""
    out: dict[str, list[dict[str, Any]]] = {t: [_keep(p, policies.PREFIX, "contains", invert=True)]
                                            for t, p in NAME.items()}
    out["SchedulerSchedule"].append(_keep("GroupName", "default", invert=True))  # schedule/default/*bdzt*
    for t, p in PATH.items():
        out.setdefault(t, []).append(_keep(p, policies.ROLE_PATH, "prefix", invert=True))
    return out


def protected_filters() -> dict[str, list[dict[str, Any]]]:
    """The allowlist: the bootstrap, test-infra, the account's own objects."""
    tags = [_keep(f"tag:{key}", value) for key, value in PROTECTED_TAGS.items()]
    tags += [_keep(f"tag:role:{key}", value) for key, value in PROTECTED_TAGS.items()]  # attachments, inline
    out: dict[str, list[dict[str, Any]]] = {"__global__": tags}
    # the bootstrap's names start with its prefix (no bounded role may create one: the
    # ceiling's HandsOffTheBootstrap); test-infra's are exact (policies.INFRA_NAMES): a
    # test object merely containing "buldoz-nightly" is the tests' and goes
    for t, p in {**NAME, **ROLE_NAME, "IAMPolicy": "Name"}.items():
        out.setdefault(t, []).extend([_keep(p, BOOTSTRAP, "prefix"), _keep(p, f"/buldoz/{BOOTSTRAP}", "prefix"),
                                      *(_keep(p, name) for name in sorted(policies.INFRA_NAMES))])
    for t, p in ROLE_NAME.items():
        out[t] += [_keep(p, name) for name in ACCOUNT_ROLES]
        out[t] += [_keep(p, prefix, "prefix") for prefix in ACCOUNT_ROLE_PREFIXES]
    for t, p in PATH.items():
        out[t] += [_keep(p, path, "prefix") for path in ACCOUNT_ROLE_PATHS]
    out["S3Bucket"].append(_keep("Name", "cf-templates-", "prefix"))  # the console's template uploads
    out["EC2VPC"] = [_keep("IsDefault", "true")]
    out["EC2Subnet"] = [_keep("DefaultVPC", "true"), _keep("DefaultForAz", "true")]
    out["EC2SecurityGroup"] = [_keep("Name", "default")]  # every VPC's own (aws-nuke keeps them too)
    # EC2NetworkACL publishes no IsDefault (v3.69.1): every VPC's default ACL is kept by
    # aws-nuke's own Filter ("cannot delete default VPC"), and EC2 refuses to delete one anyway
    out["KMSKey"] = [_keep("Manager", "AWS"), _keep("State", "PendingDeletion"),  # aws-nuke's own filter, again
                     _keep("State", "PendingReplicaDeletion")]
    # the default VPC's own gateway and main route table go with it (guard: "part of the
    # default VPC"); aws-nuke itself already refuses main route tables and shared VPCs
    for t in ("EC2InternetGateway", "EC2InternetGatewayAttachment", "EC2RouteTable"):
        out[t] = [_keep("DefaultVPC", "true")]
    # the bootstrap's GitHub OIDC provider (BatchStarterRole's trust): the one provider
    # whose URL carries no test prefix that must stay (scope keeps it too: no bdzt in it)
    out.setdefault("IAMOpenIDConnectProvider", []).append(_keep("Arn", GITHUB_OIDC, "contains"))
    return out


def running_filters(stores: Iterable[str]) -> list[dict[str, Any]]:
    """Keep the objects of the nightly runs still going (``stores``: their store
    ids, sweep.running_stores): two runs may overlap, and the janitor of one
    must not delete what the other is testing."""
    return [_keep(f"tag:{prefix}{MANAGED_BY}", store) for store in sorted(stores) for prefix in ("", "role:")]


def only_filters(approved: Mapping[str, Iterable[str]], types: Iterable[str] = TYPES) -> dict[str, list[dict[str, Any]]]:
    """For the real run: per type, keep every object but those ``approved``
    (``shared.nuke.only_filters`` over ``types``, default ``TYPES``)."""
    return _nuke.only_filters(types, approved)


def nuke_config(account: str, region: str, endpoint: str | None = None,
                running: Iterable[str] = (), approved: Mapping[str, Iterable[str]] | None = None,
                types: Iterable[str] | None = None) -> dict[str, Any]:
    """aws-nuke's configuration (JSON, which its YAML parser reads): this account
    only, the test region and global IAM, ``types`` (default ``TYPES``: every
    night's are ``types_for``), the scope and the allowlist (and the objects of
    the ``running`` stores: ``running_filters``; with ``approved``, only those
    objects may go: ``only_filters``).
    ``endpoint``: every service on one local emulator (Floci), region only."""
    types = list(TYPES if types is None else types)
    filters = protected_filters()
    filters["__global__"] += running_filters(running)
    for t, more in scope_filters().items():
        filters.setdefault(t, []).extend(more)
    for t, more in (only_filters(approved, types) if approved is not None else {}).items():
        filters.setdefault(t, []).extend(more)
    config: dict[str, Any] = {
        "regions": ["global", region],
        "blocklist": BLOCKLIST,
        "bypass-alias-check-accounts": [account],
        "accounts": {account: {"filters": filters}},
        "resource-types": {"includes": types},
        "settings": SETTINGS,
    }
    if endpoint:
        _require_local(endpoint)
        # aws-nuke maps a type to the first service its lower-cased name starts with;
        # "" (every type, and the account's session) comes last.
        services = ["sts", "iam", "ec2", "sqs", "sns", "s3", "kms", "cloudwatchlogs", "secretsmanager",
                    "codebuild", "scheduler", "budgets", "lambda",
                    # Phase A listers; "" (last) catches every other service anyway
                    "autoscaling", "elasticloadbalancing", "ssm", "events", "cloudwatch", "ecr", "dynamodb",
                    "ecs", "apigateway", "route53", "acm", "cloudfront", "cognito-idp", "rds", "eks", ""]
        config["regions"] = [region]  # an emulator has no global partition: IAM answers in the region
        config["endpoints"] = [{"region": region, "services": [{"service": s, "url": endpoint} for s in services]}]
    return config


def _require_local(endpoint: str) -> None:
    host = urlparse(endpoint).hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise JanitorError(f"--endpoint must be a local emulator (Floci), got {endpoint!r}")


# ---- the binary


def pinned(pin: Path = PIN) -> dict[str, Any]:
    return _nuke.pinned(pin)


def arch(machine: str | None = None) -> str:
    return _nuke.arch(machine, "aws-nuke")


def release_url(version: str, name: str) -> str:
    return f"{RELEASES}/{version}/aws-nuke-{version}-linux-{name}.tar.gz"


def fetch(dest: Path, *, pin: Path = PIN, machine: str | None = None, opener: Opener = _open) -> Path:
    """Download the pinned release archive for this machine, refuse it unless its
    SHA-256 is the pinned one, and extract the ``aws-nuke`` binary (only it) into ``dest``."""
    return _nuke.fetch(dest, pin=pin, url=release_url, binary="aws-nuke", machine=machine, opener=opener)


# ---- running and reading aws-nuke

def command(nuke: str, config: Path, region: str, *, real: bool) -> list[str]:
    cmd = [nuke, "run", "--config", str(config), "--no-alias-check", "--no-prompt", "--prompt-delay", "3",
           "--log-format", "json", "--default-region", region]
    if real:
        cmd += ["--no-dry-run", "--quiet", "--max-wait-retries", str(MAX_WAIT_RETRIES)]
    return cmd


# What may never be deleted, checked on the dry run's list in plain Python (not
# through aws-nuke's filters): a protected name anywhere in the object's name or
# properties, or an object outside the runner's scope.
GUARD_WORDS = [BOOTSTRAP, TEST_INFRA_STORE, "cf-templates-", GITHUB_OIDC, *ACCOUNT_ROLE_PATHS, *ACCOUNT_ROLES,
               *ACCOUNT_ROLE_PREFIXES]
# A property naming the ceiling as the object's permissions boundary is no reason to keep it:
# every test user carries it (IAMUser PermissionBoundaryARN, G1). Only that exact use.
CEILING_BOUNDARY = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:policy/" + re.escape(BOOTSTRAP) + "-ceiling")
BOUNDARY_PROPS = {"PermissionBoundaryARN"}


def _infra_name(text: str) -> str | None:
    """The test-infra name ``text`` is, or ends an ARN or URL with, if any."""
    for name in policies.INFRA_NAMES:
        if text == name or text.endswith(("/" + name, ":" + name)):
            return name
    return None


def guard(item: Mapping[str, Any], running: Iterable[str] = ()) -> str | None:
    """Why ``item`` (a would-remove object of ``parse``) must not be deleted, or
    None. ``running``: the store ids of the nightly runs still going."""
    props: Mapping[str, str] = item.get("props") or {}
    for prefix in ("tag:", "tag:role:"):
        if props.get(prefix + MANAGED_BY) in set(running):
            return f"an object of a run still going (store {props[prefix + MANAGED_BY]})"
    for text in [item["name"], *(v for k, v in props.items()
                                  if not (k in BOUNDARY_PROPS and CEILING_BOUNDARY.fullmatch(str(v))))]:
        for word in GUARD_WORDS:
            if word in str(text):
                return f"names {word!r}"
        if name := _infra_name(str(text)):
            return f"test-infra's {name!r}"
    for key, value in props.items():
        tag = key.removeprefix("tag:").removeprefix("role:")
        if key.startswith("tag:") and PROTECTED_TAGS.get(tag) == value:
            return f"tagged {tag}={value}"
    if "true" in (props.get("IsDefault"), props.get("DefaultVPC"), props.get("DefaultForAz")):
        return "part of the default VPC"
    if props.get("Manager") == "AWS":
        return "an AWS-managed key"
    if props.get("State") in ("PendingDeletion", "PendingReplicaDeletion"):
        return "a key already scheduled for deletion"
    if item["type"] == "EC2SecurityGroup" and props.get("Name") == "default":
        return "a VPC's default security group (goes with its VPC)"
    if item["type"] in NAME:  # a None property: the object's name as aws-nuke prints it (_keep)
        named = item["name"] if NAME[item["type"]] is None else props.get(NAME[item["type"]], "")
        if policies.PREFIX not in named:
            return f"out of the runner's scope (no {policies.PREFIX!r} in its name)"
    if item["type"] in PATH and not props.get(PATH[item["type"]], "").startswith(policies.ROLE_PATH):
        return f"out of the runner's scope (not under {policies.ROLE_PATH})"
    if item["type"] not in TYPES:
        return "a type the janitor does not handle"
    return None


def janitor(*, account: str, region: str, work: Path, nuke: Callable[[Path], Path], run: Runner | None = None,
            budget: float | None = None, clock: Clock = time.monotonic, endpoint: str | None = None,
            dry_run_only: bool = False, running: Iterable[str] = (),
            still_running: Callable[[], Iterable[str]] | None = None,
            types: Iterable[str] | None = None) -> dict[str, Any]:
    """Dry run, guard, real run (``shared.nuke.janitor``). ``nuke(work)`` returns
    the binary (``fetch``, or a given one). ``running``: store ids of other
    nightly runs still going, whose objects are kept. ``types``: the aws-nuke
    types of this run (default ``TYPES``; the night's: ``types_for``), the
    ``WEEKLY`` ones left out reported as ``weekly_skipped``. Never raises: a
    failure is in the report (``errors``)."""
    types = list(TYPES if types is None else types)
    report = _nuke.janitor(work=work, version=pinned()["version"], nuke=nuke, run=run or _run, budget=budget,
                           clock=clock, dry_run_only=dry_run_only, running=running, still_running=still_running,
                           config=lambda stores, approved: nuke_config(account, region, endpoint, stores, approved,
                                                                       types),
                           command=lambda binary, config, real: command(binary, config, region, real=real),
                           guard=guard, rules=BENIGN, tool="aws-nuke", max_removals=MAX_REMOVALS,
                           min_budget=MIN_BUDGET)
    report["weekly_skipped"] = sorted(t for t in WEEKLY if t not in types)
    return report


# aws-nuke error lines that are no failure (warnings in the report, not red):
# (pattern, why). Night of 12-17: 35 of the first, 4 of the second, all harmless.
BENIGN = [
    # ListQueues still lists a queue for up to a minute after DeleteQueue (the same lag
    # as after CreateQueue, buldoz-aws mapping SQS `lookup`); aws-nuke re-lists between
    # its deletion passes, and ListQueueTags on such a queue answers NonExistentQueue
    (re.compile(r"NonExistentQueue"), "a queue just deleted, still listed by ListQueues"),
    # the ceiling's HandsOffTheBootstrap denies listing the bootstrap roles' policies
    # (kept anyway); README § Ceiling: the optional change that lifts it
    (re.compile(re.escape(BOOTSTRAP)), "a list call the ceiling denies on the bootstrap (kept anyway)"),
]


def benign(error: str) -> str | None:
    """Why an aws-nuke error line is no failure, or None (it is red)."""
    return _nuke.benign(error, BENIGN)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--account", required=True)
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"), required=not os.environ.get("AWS_REGION"))
    parser.add_argument("--out", help="write the JSON report here (default stdout)")
    parser.add_argument("--work", type=Path, help="config and binary (default: a temporary directory)")
    parser.add_argument("--nuke", help="an aws-nuke binary to use instead of the pinned download")
    parser.add_argument("--budget-seconds", type=float,
                        help=f"stop after this long (default: {sweep.RESERVE:.0f} s before the CodeBuild build's "
                             f"timeout, else {sweep.DEFAULT_BUDGET:.0f} s)")
    parser.add_argument("--dry-run-only", action="store_true", help="list, delete nothing")
    parser.add_argument("--all-types", action="store_true",
                        help=f"the weekly types too ({', '.join(sorted(WEEKLY))}), whatever the day")
    parser.add_argument("--endpoint", help="a local emulator (Floci) for every service: tests only")
    parser.add_argument("--store-id", default=os.environ.get("BULDOZ_TEST_STORE_ID", sweep.LEGACY_STORE_ID),
                        help="this run's store id (default: BULDOZ_TEST_STORE_ID): its objects go")
    parser.add_argument("--project", default=os.environ.get("CODEBUILD_BUILD_ID", "").partition(":")[0] or None,
                        help="keep the objects of this CodeBuild project's other builds still running "
                             "(default: the project of CODEBUILD_BUILD_ID)")
    args = parser.parse_args(argv)
    errors: list[dict[str, str]] = []
    running: set[str] = set()
    if args.project:
        # unknown (a failed call): red, and the run goes on as if no other run were going
        running = (sweep.running_stores(sweep.codebuild_client(args.region), args.project, errors) or set()) \
            - {args.store_id}
    budget = args.budget_seconds if args.budget_seconds is not None else sweep.default_budget(os.environ, time.time())

    def nuke(work: Path) -> Path:
        return Path(args.nuke) if args.nuke else fetch(work)

    def still_running() -> set[str]:  # asked again before the real run; unknown: red, as above
        if not args.project:
            return set()
        return (sweep.running_stores(sweep.codebuild_client(args.region), args.project, errors) or set()) \
            - {args.store_id}

    with tempfile.TemporaryDirectory(prefix="bdz-janitor-") as tmp:
        report = janitor(account=args.account, region=args.region, work=args.work or Path(tmp), nuke=nuke,
                         budget=budget, endpoint=args.endpoint, dry_run_only=args.dry_run_only, running=running,
                         still_running=still_running, types=types_for(dt.datetime.now(dt.UTC).date(), args.all_types))
    report["errors"] += [f"{e['call']} {e['resource']}: {e['code']}: {e['message']}" for e in errors]
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n", "utf-8")
    else:
        print(text)
    return 1 if failed(report) else 0


if __name__ == "__main__":
    sys.exit(main())

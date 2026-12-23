"""The trust chain played end to end: the bootstrap's ceiling and deploy role
(bootstrap.cfn.yaml) and test-infra's documents (policies.py) evaluated
together, as IAM does, for each principal of the test account, against the
attack paths of the security review of 12-17 and the calls each principal
needs.

A small evaluator (``Principal.may``): an explicit deny anywhere wins; else
an allow is needed in the principal's own documents and, when it has one, in
its permissions boundary. It knows the parts of the policy language these
documents use (Action/NotAction, Resource/NotResource, ``*``/``?`` patterns,
the String/Arn operators, their negations matching an absent key). IAM itself
is not emulated by Floci: a real night checks the rest."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import policies
import pytest
import yaml

ACCOUNT, REGION, PARTITION = "123456789012", "eu-north-1", "aws"
TEMPLATE = Path(__file__).resolve().parents[2] / "bootstrap.cfn.yaml"
IAM = f"arn:aws:iam::{ACCOUNT}"
CEILING_ARN = f"{IAM}:policy/buldoz-bootstrap-ceiling"
SECRET = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:buldoz-bootstrap/github-app-AbC123"
ROLE = f"{IAM}:role/buldoz-test/"
RUNNER, SCHEDULER = ROLE + policies.RUNNER_ROLE, ROLE + policies.SCHEDULER_ROLE
TEST_ROLE = ROLE + "bdzt-evil"
TEST_USER = f"{IAM}:user/buldoz-test/bdzt-u"
NIGHTLY = f"arn:aws:codebuild:{REGION}:{ACCOUNT}:project/{policies.NIGHTLY_PROJECT}"
DEPLOY_PROJECT = f"arn:aws:codebuild:{REGION}:{ACCOUNT}:project/{policies.DEPLOY_PROJECT}"
DEPLOY_SCHEDULE = f"arn:aws:scheduler:{REGION}:{ACCOUNT}:schedule/default/{policies.DEPLOY_SCHEDULE}"
LOG_GROUP = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{policies.LOG_GROUP}"
RUNNER_POLICY = f"{IAM}:policy/buldoz-test/{policies.RUNNER_POLICIES[0]}"
STARTER = f"{IAM}:role/buldoz-bootstrap-batch-starter"


class _Cfn(yaml.SafeLoader):
    pass


def _tag(loader: yaml.SafeLoader, suffix: str, node: yaml.Node) -> Any:
    value = (loader.construct_scalar(node) if isinstance(node, yaml.ScalarNode)
             else loader.construct_sequence(node, deep=True) if isinstance(node, yaml.SequenceNode)
             else loader.construct_mapping(node, deep=True))
    return {"Ref": value} if suffix == "Ref" else {f"Fn::{suffix}": value}


_Cfn.add_multi_constructor("!", _tag)
REFS = {"AWS::Partition": PARTITION, "AWS::AccountId": ACCOUNT, "AWS::Region": REGION,
        "AWS::StackName": "buldoz-bootstrap", "Ceiling": CEILING_ARN, "GitHubAppSecret": SECRET,
        "StateBucket": f"buldoz-bootstrap-state-{ACCOUNT}", "StateBucket.Arn": f"arn:aws:s3:::buldoz-bootstrap-state-{ACCOUNT}",
        "DeployRole.Arn": f"{IAM}:role/buldoz-bootstrap-deploy", "DeployProject": DEPLOY_PROJECT,
        "DeployLogs.Arn": f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/buldoz/buldoz-bootstrap-deploy:*"}


def resolve(value: Any) -> Any:
    """The template's intrinsics, with this test's account and region."""
    if isinstance(value, list):
        return [resolve(v) for v in value]
    if isinstance(value, dict):
        if set(value) == {"Ref"}:
            return REFS.get(value["Ref"], f"<{value['Ref']}>")  # what the policies do not use
        if set(value) == {"Fn::GetAtt"}:
            name = value["Fn::GetAtt"] if isinstance(value["Fn::GetAtt"], str) else ".".join(value["Fn::GetAtt"])
            return REFS.get(name, f"<{name}>")
        if set(value) == {"Fn::FindInMap"}:
            return "mapped"
        if set(value) == {"Fn::Sub"}:
            text = value["Fn::Sub"]
            for key, ref in REFS.items():
                text = text.replace("${" + key + "}", ref)
            return text
        return {k: resolve(v) for k, v in value.items()}
    return value


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _like(pattern: str, value: str, case: bool = True) -> bool:
    if not case:
        pattern, value = pattern.lower(), value.lower()
    return fnmatch.fnmatchcase(value, pattern.replace("[", "[[]"))


def _condition(condition: dict[str, Any], context: dict[str, str]) -> bool:
    for operator, keys in condition.items():
        # <op>IfExists: true when the key is absent, <op> otherwise
        if_exists = operator.endswith("IfExists")
        base = operator.removesuffix("IfExists")
        for key, wanted in keys.items():
            wanted, value = _list(wanted), context.get(key)
            if base == "Null":
                if (value is None) != (str(wanted[0]).lower() == "true"):
                    return False
                continue
            negated = "Not" in base
            if value is None:
                if not negated and not if_exists:
                    return False
                continue
            like = base.replace("Not", "") in ("StringLike", "ArnLike", "ArnEquals")
            hit = any(_like(w, value) if like else w == value for w in wanted)
            if hit == negated:
                return False
    return True


def _applies(statement: dict[str, Any], action: str, resource: str, context: dict[str, str]) -> bool:
    if "Action" in statement:
        if not any(_like(a, action, case=False) for a in _list(statement["Action"])):
            return False
    elif any(_like(a, action, case=False) for a in _list(statement["NotAction"])):
        return False
    if "Resource" in statement:
        if not any(_like(r, resource) for r in _list(statement["Resource"])):
            return False
    elif any(_like(r, resource) for r in _list(statement["NotResource"])):
        return False
    return _condition(statement.get("Condition", {}), context)


@dataclass
class Principal:
    arn: str
    documents: list[dict[str, Any]]
    boundary: dict[str, Any] | None = None

    def may(self, action: str, resource: str = "*", **context: str) -> bool:
        context = {"aws:PrincipalArn": self.arn, "aws:RequestedRegion": REGION, **context}
        docs = [*self.documents, *([self.boundary] if self.boundary else [])]
        statements = [(d, s) for d in docs for s in d["Statement"] if _applies(s, action, resource, context)]
        if any(s["Effect"] == "Deny" for _, s in statements):
            return False
        allowed = {id(d) for d, s in statements if s["Effect"] == "Allow"}
        return any(id(d) in allowed for d in self.documents) and (
            self.boundary is None or id(self.boundary) in allowed)


@pytest.fixture(scope="module")
def template() -> dict[str, Any]:
    return resolve(yaml.load(TEMPLATE.read_text("utf-8"), Loader=_Cfn))  # noqa: S506 - SafeLoader subclass


@pytest.fixture(scope="module")
def ceiling(template) -> dict[str, Any]:
    document = template["Resources"]["Ceiling"]["Properties"]["PolicyDocument"]
    assert "${" not in json.dumps(document) and "<" not in json.dumps(document)  # every reference resolved
    return document


@pytest.fixture(scope="module")
def runner(ceiling) -> Principal:
    return Principal(RUNNER, [
        policies.runner_policy(account=ACCOUNT, region=REGION, secret_arn=SECRET, log_group=policies.LOG_GROUP,
                               ceiling_arn=CEILING_ARN),
        policies.runner_infra_policy(account=ACCOUNT, region=REGION),
        policies.runner_net_policy(account=ACCOUNT, region=REGION),
        policies.runner_svc_policy(account=ACCOUNT, region=REGION),
        policies.runner_edge_policy(account=ACCOUNT, region=REGION),
        policies.runner_native_policy(account=ACCOUNT, region=REGION, ceiling_arn=CEILING_ARN)], ceiling)


@pytest.fixture(scope="module")
def starter(template) -> Principal:
    """The batch starter (bootstrap.cfn.yaml BatchStarterRole): assumed by the buldoz-aws
    label workflow through GitHub OIDC, not bounded by the ceiling, one job."""
    (policy,) = template["Resources"]["BatchStarterRole"]["Properties"]["Policies"]
    assert "${" not in json.dumps(resolve(policy)) and "<" not in json.dumps(resolve(policy))
    return Principal(STARTER, [policy["PolicyDocument"]])


@pytest.fixture(scope="module")
def test_role(ceiling) -> Principal:
    """A role the tests could create: under the test path, the ceiling as its
    boundary (it cannot be created otherwise), and a policy allowing everything."""
    return Principal(TEST_ROLE, [{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}], ceiling)


@pytest.fixture(scope="module")
def test_user(ceiling) -> Principal:
    """A user the tests could create (G1): under the test path, the ceiling as its boundary
    (it cannot be created otherwise), a policy allowing everything, and the key the tests
    made for it in a stranger's hands."""
    return Principal(TEST_USER, [{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}], ceiling)


@pytest.fixture(scope="module")
def scheduler(ceiling) -> Principal:
    return Principal(SCHEDULER, [policies.scheduler_policy(account=ACCOUNT, region=REGION)], ceiling)


@pytest.fixture(scope="module")
def deploy(template) -> Principal:
    (policy,) = template["Resources"]["DeployRole"]["Properties"]["Policies"]
    assert "${" not in json.dumps(policy) and "<" not in json.dumps(policy)
    return Principal(f"{IAM}:role/buldoz-bootstrap-deploy", [policy["PolicyDocument"]])


def test_the_ceiling_fits_a_managed_policy(ceiling):
    assert len(json.dumps(ceiling, separators=(",", ":"))) < 6144  # characters, whitespace excluded


# What the review found (12-17): a bounded role with an inline "*" policy reaching the
# unbounded deploy role through test-infra's own roles, schedule or projects.
ATTACKS = [
    ("iam:PutRolePolicy", SCHEDULER, {}),  # give the scheduler role more
    ("iam:UpdateAssumeRolePolicy", SCHEDULER, {}),  # ...or trust a test role, then:
    ("sts:AssumeRole", SCHEDULER, {}),  # be it, and StartBuild the deploy with another buildspec
    ("sts:AssumeRole", RUNNER, {}),
    ("iam:AttachRolePolicy", SCHEDULER, {"iam:PolicyARN": f"{IAM}:policy/buldoz-test/bdzt-p"}),
    ("iam:PassRole", SCHEDULER, {"iam:PassedToService": "scheduler.amazonaws.com"}),  # a bdzt schedule as it
    ("iam:PassRole", RUNNER, {"iam:PassedToService": "codebuild.amazonaws.com"}),  # a bdzt project as the runner
    ("iam:PassRole", RUNNER, {"iam:PassedToService": "lambda.amazonaws.com"}),
    ("iam:CreatePolicyVersion", RUNNER_POLICY, {}),
    ("iam:DeleteRolePermissionsBoundary", RUNNER, {}),
    ("iam:AttachRolePolicy", TEST_ROLE, {"iam:PolicyARN": RUNNER_POLICY}),  # the runner's App key, elsewhere
    ("iam:CreateRole", ROLE + "buldoz-nightly-x", {"iam:PermissionsBoundary": CEILING_ARN}),
    ("iam:CreateRole", ROLE + "bdzt-free", {}),  # without the ceiling
    ("scheduler:UpdateSchedule", DEPLOY_SCHEDULE, {}),
    ("scheduler:DeleteSchedule", DEPLOY_SCHEDULE, {}),
    ("scheduler:CreateSchedule", f"arn:aws:scheduler:{REGION}:{ACCOUNT}:schedule/default/buldoz-nightly-x", {}),
    ("codebuild:StartBuild", DEPLOY_PROJECT, {}),
    ("codebuild:UpdateProject", DEPLOY_PROJECT, {}),
    ("codebuild:StartBuild", NIGHTLY, {}),  # with a buildspec override, as the runner
    ("codebuild:UpdateProject", NIGHTLY, {}),
    ("logs:DeleteLogGroup", LOG_GROUP, {}),
    ("iam:UpdateAssumeRolePolicy", TEST_ROLE, {}),  # open a test role to another account later
    # the decided ceiling items (Phase A) open bdzt* buckets and user/buldoz-test/ only:
    ("s3:PutBucketPolicy", f"arn:aws:s3:::buldoz-bootstrap-state-{ACCOUNT}", {}),
    ("s3:PutBucketPolicy", "arn:aws:s3:::someones-bucket", {}),
    ("iam:CreateUser", f"{IAM}:user/bdzt-free", {"iam:PermissionsBoundary": CEILING_ARN}),  # outside the test path
    # G1 (ceiling v7): users, keys and groups under the test path only, every user bounded
    ("iam:CreateUser", f"{IAM}:user/buldoz-test/bdzt-free", {}),  # without the ceiling
    ("iam:CreateUser", f"{IAM}:user/buldoz-test/bdzt-free",
     {"iam:PermissionsBoundary": f"{IAM}:policy/buldoz-test/bdzt-p"}),  # with another boundary
    ("iam:CreateAccessKey", f"{IAM}:user/bdzt-u", {}),  # a key outside the test path
    ("iam:CreateAccessKey", f"{IAM}:user/admin", {}),
    ("iam:DeleteUserPermissionsBoundary", TEST_USER, {}),  # unbound a test user, then use its key
    ("iam:PutUserPermissionsBoundary", TEST_USER, {"iam:PermissionsBoundary": f"{IAM}:policy/buldoz-test/bdzt-p"}),
    ("iam:CreateLoginProfile", TEST_USER, {}),  # a password, even there
    ("iam:CreateGroup", f"{IAM}:group/bdzt-g", {}),
    ("iam:AddUserToGroup", f"{IAM}:group/admins", {}),
    ("iam:PutGroupPolicy", f"{IAM}:group/admins", {}),
    ("iam:AttachUserPolicy", TEST_USER, {"iam:PolicyARN": RUNNER_POLICY}),  # the runner's App key, on a user
    ("iam:AttachGroupPolicy", f"{IAM}:group/buldoz-test/bdzt-g", {"iam:PolicyARN": RUNNER_POLICY}),
    ("kms:PutKeyPolicy", f"arn:aws:kms:{REGION}:{ACCOUNT}:key/k", {}),
    ("kms:CreateGrant", f"arn:aws:kms:{REGION}:{ACCOUNT}:key/k", {}),  # a grant not made by Lambda
    ("lambda:AddPermission", f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:bdzt-f", {"lambda:Principal": "210987654321"}),
    # the batch starter (bootstrap): nothing bounded assumes, re-trusts or passes it
    ("sts:AssumeRole", STARTER, {}),
    ("iam:UpdateAssumeRolePolicy", STARTER, {}),
    ("iam:PutRolePolicy", STARTER, {}),
    ("iam:PassRole", STARTER, {"iam:PassedToService": "codebuild.amazonaws.com"}),
]


@pytest.mark.parametrize(("action", "resource", "context"), ATTACKS, ids=[f"{a}:{r.rsplit(':', 1)[-1]}"
                                                                         for a, r, _ in ATTACKS])
def test_no_bounded_role_takes_an_attack_step(runner, test_role, scheduler, test_user, action, resource, context):
    principals = [runner, test_role, scheduler]
    assert not test_user.may(action, resource, **{"aws:PrincipalType": "User", **context})
    if (action, resource) == ("codebuild:StartBuild", DEPLOY_PROJECT):
        principals.remove(scheduler)  # its one job: what the others must not reach is the scheduler role
    for principal in principals:
        assert not principal.may(action, resource, **context), (principal.arn, action, resource)


def test_a_test_role_cannot_read_the_app_key_nor_write_the_nightlys_logs(runner, test_role):
    assert runner.may("secretsmanager:GetSecretValue", SECRET)
    assert runner.may("logs:PutLogEvents", f"{LOG_GROUP}:log-stream:s")
    assert not test_role.may("secretsmanager:GetSecretValue", SECRET)
    assert not test_role.may("logs:PutLogEvents", f"{LOG_GROUP}:log-stream:s")


def test_the_bounded_roles_still_do_their_work(runner, test_role, scheduler):
    bucket = "arn:aws:s3:::bdzt-bucket"
    assert runner.may("iam:CreateRole", ROLE + "bdzt-role", **{"iam:PermissionsBoundary": CEILING_ARN})
    assert runner.may("iam:PutRolePolicy", ROLE + "bdzt-role")
    assert runner.may("iam:PassRole", ROLE + "bdzt-role", **{"iam:PassedToService": "lambda.amazonaws.com"})
    assert runner.may("sqs:CreateQueue", f"arn:aws:sqs:{REGION}:{ACCOUNT}:bdzt-q")
    assert runner.may("s3:CreateBucket", bucket)
    assert runner.may("lambda:AddPermission", f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:bdzt-f",
                      **{"lambda:Principal": "sqs.amazonaws.com"})
    assert runner.may("codebuild:BatchGetBuilds", NIGHTLY) and runner.may("iam:GetRole", SCHEDULER)
    assert runner.may("scheduler:GetSchedule", DEPLOY_SCHEDULE)
    assert test_role.may("sqs:CreateQueue", f"arn:aws:sqs:{REGION}:{ACCOUNT}:anything")  # capped, not denied
    assert scheduler.may("codebuild:StartBuild", DEPLOY_PROJECT)
    # Lambda's own grant on aws/lambda for environment variables, made with the caller's
    # credentials: the key policy allows it, so only the ceiling could stop it (night of 12-18)
    assert test_role.may("kms:CreateGrant", f"arn:aws:kms:{REGION}:{ACCOUNT}:key/aws-lambda",
                         **{"kms:ViaService": f"lambda.{REGION}.amazonaws.com"})
    assert not runner.may("sqs:CreateQueue", f"arn:aws:sqs:eu-west-1:{ACCOUNT}:bdzt-q",
                          **{"aws:RequestedRegion": "eu-west-1"})


def test_the_phase_a_permissions_do_their_work_and_no_more(runner, test_role):
    """The new documents (policies.py runner_net/svc/edge_policy) against the ceiling."""
    assert runner.may("ec2:CreateInternetGateway") and runner.may("ec2:RunInstances")
    assert not runner.may("ec2:CreateInternetGateway", **{"aws:RequestedRegion": "eu-west-1"})
    assert runner.may("dynamodb:CreateTable", f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/bdzt-t")
    assert not runner.may("dynamodb:CreateTable", f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/other")
    assert runner.may("elasticloadbalancing:CreateLoadBalancer",
                      f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/bdzt-alb/0f1e2d")
    assert runner.may("iam:CreateInstanceProfile", f"{IAM}:instance-profile/buldoz-test/bdzt-p")
    assert not runner.may("iam:CreateInstanceProfile", f"{IAM}:instance-profile/other")  # ceiling and own scope
    assert runner.may("iam:PassRole", ROLE + "bdzt-node", **{"iam:PassedToService": "eks.amazonaws.com"})
    assert runner.may("events:PutRule", f"arn:aws:events:{REGION}:{ACCOUNT}:rule/bdzt-r")
    assert runner.may("route53:CreateHostedZone") and runner.may("cloudfront:CreateDistribution")
    assert runner.may("eks:CreateCluster") and not runner.may("eks:CreateCluster",
                                                              **{"aws:RequestedRegion": "us-east-1"})
    assert runner.may("apigateway:POST", f"arn:aws:apigateway:{REGION}::/restapis")
    # parameter values only under the prefix; secret values never (test_policies pins both)
    assert runner.may("ssm:GetParameter", f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/bdzt-p")
    assert not runner.may("ssm:GetParameter", f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/other")
    # the ceiling's IamWritesUnderTestPathOnly still denies OIDC providers (no path):
    # the known Phase A gap, policies.py OidcProvidersUnderTest; a ceiling row would lift it
    assert not runner.may("iam:CreateOpenIDConnectProvider", f"{IAM}:oidc-provider/bdzt-issuer.example.com")
    # a test role reaches no further than the runner where it matters
    assert not test_role.may("ecs:UpdateService", f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/bdzt-c/svc",
                             **{"aws:RequestedRegion": "eu-west-1"})


def test_the_decided_ceiling_items_open_exactly_the_two_types(runner, test_role):
    """Phase A's bootstrap change: a test role (any policy, the ceiling as boundary) may
    now put a bucket policy on bdzt* buckets and create users under /buldoz-test/, and
    nothing else moved; the runner's own documents still deny bucket policies (until A6)."""
    assert test_role.may("s3:PutBucketPolicy", "arn:aws:s3:::bdzt-bucket")
    assert test_role.may("s3:DeleteBucketPolicy", "arn:aws:s3:::bdzt-bucket")
    assert not test_role.may("s3:PutBucketPolicy", f"arn:aws:s3:::buldoz-bootstrap-state-{ACCOUNT}")
    assert not test_role.may("s3:PutBucketAcl", "arn:aws:s3:::bdzt-bucket")  # NoSharing holds
    assert test_role.may("iam:CreateUser", TEST_USER, **{"iam:PermissionsBoundary": CEILING_ARN})
    assert test_role.may("iam:DeleteUser", TEST_USER)
    assert not test_role.may("iam:CreateUser", f"{IAM}:user/bdzt-u", **{"iam:PermissionsBoundary": CEILING_ARN})
    assert not runner.may("s3:PutBucketPolicy", "arn:aws:s3:::bdzt-bucket")  # NoBucketExposure


def test_g1_users_groups_and_keys_do_their_work(runner):
    """The G1 samples' calls (buldoz-aws#39: User, Group, AccessKey, UserToGroupAddition),
    as the runner makes them, under the ceiling v7."""
    group = f"{IAM}:group/buldoz-test/bdzt-g"
    assert runner.may("iam:CreateUser", TEST_USER, **{"iam:PermissionsBoundary": CEILING_ARN})
    assert not runner.may("iam:CreateUser", TEST_USER)  # TestUsersBounded, and the ceiling
    for action in ("iam:TagUser", "iam:PutUserPolicy", "iam:DeleteUserPolicy", "iam:CreateAccessKey",
                   "iam:UpdateAccessKey", "iam:DeleteAccessKey", "iam:DeleteLoginProfile", "iam:DeleteUser",
                   "iam:GetUser", "iam:ListAccessKeys", "iam:ListGroupsForUser"):
        assert runner.may(action, TEST_USER), action
    assert runner.may("iam:PutUserPermissionsBoundary", TEST_USER, **{"iam:PermissionsBoundary": CEILING_ARN})
    for action in ("iam:CreateGroup", "iam:PutGroupPolicy", "iam:AddUserToGroup", "iam:RemoveUserFromGroup",
                   "iam:DeleteGroupPolicy", "iam:DeleteGroup", "iam:GetGroup"):
        assert runner.may(action, group), action
    assert runner.may("iam:AttachUserPolicy", TEST_USER, **{"iam:PolicyARN": f"{IAM}:policy/buldoz-test/bdzt-p"})
    # not without the prefix, nor outside the path, nor another policy than the tests'
    assert not runner.may("iam:CreateAccessKey", f"{IAM}:user/buldoz-test/someone")
    assert not runner.may("iam:CreateGroup", f"{IAM}:group/bdzt-g")
    assert not runner.may("iam:AttachGroupPolicy", group,
                          **{"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"})
    assert not runner.may("iam:CreateLoginProfile", TEST_USER)
    assert not runner.may("iam:DeleteUserPermissionsBoundary", TEST_USER)  # the janitor keeps it on


def test_a_test_users_key_can_do_nothing(test_user):
    """A key the tests make (AWS::IAM::AccessKey), used by anyone: the ceiling's
    TestUsersNeverAct denies every call a bounded user signs, whatever its policies."""
    for action, resource in [("s3:ListAllMyBuckets", "*"), ("sqs:CreateQueue", f"arn:aws:sqs:{REGION}:{ACCOUNT}:bdzt-q"),
                             ("iam:CreateAccessKey", TEST_USER), ("iam:ListUsers", "*"),
                             ("ec2:RunInstances", "*")]:
        assert not test_user.may(action, resource, **{"aws:PrincipalType": "User"}), action
    # roles are not users: the same ceiling leaves them working
    assert Principal(TEST_ROLE, test_user.documents, test_user.boundary).may(
        "sqs:CreateQueue", f"arn:aws:sqs:{REGION}:{ACCOUNT}:bdzt-q", **{"aws:PrincipalType": "AssumedRole"})


def test_g1_receipt_rules_network_acls_and_docdb_do_their_work(runner):
    acl = f"arn:aws:ec2:{REGION}:{ACCOUNT}:network-acl/acl-0123"
    cluster = f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster:bdzt-docdb"
    assert runner.may("ses:CreateReceiptRuleSet") and runner.may("ses:UpdateReceiptRule")
    assert not runner.may("ses:SetActiveReceiptRuleSet")  # never routes the account's mail
    assert not runner.may("ses:CreateReceiptRuleSet", **{"aws:RequestedRegion": "eu-west-1"})
    assert runner.may("ec2:CreateNetworkAcl", acl) and runner.may("ec2:CreateNetworkAcl", f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpc/vpc-1")
    assert runner.may("ec2:ReplaceNetworkAclEntry", acl)
    assert runner.may("ec2:CreateTags", acl, **{"ec2:CreateAction": "CreateNetworkAcl"})
    assert runner.may("rds:CreateDBCluster", cluster)
    assert runner.may("rds:CreateDBCluster", f"arn:aws:rds:{REGION}:{ACCOUNT}:subgrp:default")
    assert runner.may("rds:CreateDBCluster", f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster-pg:default.docdb5.0")
    assert runner.may("rds:DeleteDBCluster", cluster)
    assert not runner.may("rds:DeleteDBCluster", f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster:someones")
    assert not runner.may("iam:CreateServiceLinkedRole",  # the owner makes AWSServiceRoleForRDS once
                          f"{IAM}:role/aws-service-role/rds.amazonaws.com/AWSServiceRoleForRDS")


def test_the_batch_starter_only_starts_the_nightly(starter):
    """Decided item 3: the buldoz-aws label workflow's role starts (and watches) the
    nightly project on a pull request's head, and can do nothing else."""
    assert starter.may("codebuild:StartBuild", NIGHTLY)
    assert starter.may("codebuild:BatchGetBuilds", NIGHTLY)
    assert not starter.may("codebuild:StartBuild", DEPLOY_PROJECT)
    assert not starter.may("codebuild:UpdateProject", NIGHTLY)
    assert not starter.may("secretsmanager:GetSecretValue", SECRET)
    assert not starter.may("iam:PassRole", RUNNER, **{"iam:PassedToService": "codebuild.amazonaws.com"})
    assert not starter.may("s3:GetObject", f"arn:aws:s3:::buldoz-bootstrap-state-{ACCOUNT}/state")


def test_the_deploy_role_still_manages_test_infra(deploy):
    """The deploy role carries no boundary: the ceiling's hands-off does not reach it."""
    assert deploy.may("iam:CreatePolicyVersion", RUNNER_POLICY)
    assert deploy.may("iam:UpdateAssumeRolePolicy", SCHEDULER)
    assert deploy.may("iam:CreateRole", RUNNER, **{"iam:PermissionsBoundary": CEILING_ARN})
    assert deploy.may("iam:PassRole", RUNNER, **{"iam:PassedToService": "codebuild.amazonaws.com"})
    assert deploy.may("codebuild:UpdateProject", NIGHTLY) and deploy.may("codebuild:StartBuild", NIGHTLY)
    assert deploy.may("scheduler:UpdateSchedule", DEPLOY_SCHEDULE)
    assert deploy.may("logs:PutRetentionPolicy", LOG_GROUP)
    assert deploy.may("codebuild:BatchGetBuilds", NIGHTLY)  # deploy.py nightly_running
    assert not deploy.may("iam:CreateRole", ROLE + "x")  # never without the ceiling
    assert not deploy.may("codebuild:UpdateProject", DEPLOY_PROJECT)


def test_the_evaluator_reads_negations_and_absent_keys():
    deny = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"},
                          {"Effect": "Deny", "Action": "iam:CreateRole", "Resource": "*",
                           "Condition": {"StringNotEquals": {"iam:PermissionsBoundary": "b"}}}]}
    p = Principal("arn:aws:iam::1:role/r", [deny])
    assert not p.may("iam:CreateRole") and p.may("iam:CreateRole", **{"iam:PermissionsBoundary": "b"})
    assert p.may("IAM:createrole", **{"iam:PermissionsBoundary": "b"})  # actions ignore case
    bounded = Principal("arn:aws:iam::1:role/r", [deny], {"Statement": [
        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    assert bounded.may("s3:GetObject", "arn:aws:s3:::b/k") and not bounded.may("sqs:CreateQueue")
    if_exists = Principal("arn:aws:iam::1:role/r", [{"Statement": [
        {"Effect": "Allow", "Action": "lambda:DeleteEventSourceMapping", "Resource": "*",
         "Condition": {"ArnLikeIfExists": {"lambda:FunctionArn": "arn:aws:lambda:*:*:function:bdzt-*"}}}]}])
    assert if_exists.may("lambda:DeleteEventSourceMapping")  # no key: allowed
    assert if_exists.may("lambda:DeleteEventSourceMapping", **{"lambda:FunctionArn": "arn:aws:lambda:r:1:function:bdzt-f"})
    assert not if_exists.may("lambda:DeleteEventSourceMapping", **{"lambda:FunctionArn": "arn:aws:lambda:r:1:function:x"})


# ---- M7.5: the runner under the generated documents (main.py, runner_allows = "generated").
# The generated allows name a few actions the hand-written ones never did
# (nightly/tests/test_generated_allows.py GENERATED_ONLY): this plays them against the kept
# denies and the ceiling, and the attack paths again.


@pytest.fixture(scope="module")
def generated_runner(runner, ceiling) -> Principal:
    """main.py under "generated": the six hand-written documents stripped of what the
    snapshot covers (A1 and G1 included), plus the snapshot's documents."""
    import generated
    return Principal(RUNNER, [
        *[policies.without_generated(document) for document in runner.documents],
        *[document for _, document in generated.documents(account=ACCOUNT, region=REGION)]], ceiling)


def test_no_attack_step_opens_under_the_generated_documents(generated_runner):
    for action, resource, context in ATTACKS:
        assert not generated_runner.may(action, resource, **context), (action, resource)


def test_the_generated_only_grants_stay_denied(generated_runner):
    """What the generated documents allow beyond the hand-written ones is caught by
    the kept NoEscalation deny or the ceiling (GENERATED_ONLY's reasons)."""
    role, key = ROLE + "bdzt-role", f"arn:aws:kms:{REGION}:{ACCOUNT}:key/k"
    assert not generated_runner.may("iam:PutRolePermissionsBoundary", role)
    assert not generated_runner.may("iam:DeleteRolePermissionsBoundary", role)
    assert not generated_runner.may("iam:UpdateAssumeRolePolicy", role)
    assert not generated_runner.may("iam:DetachGroupPolicy", f"{IAM}:group/admins")  # outside the test path
    assert not generated_runner.may("iam:DetachUserPolicy", f"{IAM}:user/admin")  # outside the test path
    assert not generated_runner.may("kms:PutKeyPolicy", key)
    assert not generated_runner.may("kms:CreateGrant", key)  # a grant not made by Lambda
    # A1 and G1 (buldoz-aws#37, #39): the EIP mapping's transfer create, a user's boundary
    assert not generated_runner.may("ec2:AcceptAddressTransfer",
                                    f"arn:aws:ec2:{REGION}:{ACCOUNT}:elastic-ip/eipalloc-1")
    assert not generated_runner.may("ec2:EnableAddressTransfer",
                                    f"arn:aws:ec2:{REGION}:{ACCOUNT}:elastic-ip/eipalloc-1")
    assert not generated_runner.may("iam:DeleteUserPermissionsBoundary", TEST_USER)
    # VPN gateways: attach only, in the region, and none can be made
    assert generated_runner.may("ec2:AttachVpnGateway", f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpn-gateway/vgw-1")
    assert not generated_runner.may("ec2:AttachVpnGateway", f"arn:aws:ec2:eu-west-1:{ACCOUNT}:vpn-gateway/vgw-1",
                                    **{"aws:RequestedRegion": "eu-west-1"})
    assert not generated_runner.may("ec2:CreateVpnGateway")
    # the referenced group and user (group/**, user/**): capped to the test path
    for action, resource in [("iam:AddUserToGroup", f"{IAM}:group/admins"),
                             ("iam:RemoveUserFromGroup", f"{IAM}:group/admins"),
                             ("iam:CreateAccessKey", f"{IAM}:user/admin"),
                             ("iam:UpdateAccessKey", f"{IAM}:user/admin"),
                             ("iam:DeleteAccessKey", f"{IAM}:user/admin")]:
        assert not generated_runner.may(action, resource), action
    assert generated_runner.may("kms:CreateGrant", key,  # Lambda's own, as the hand-written mode has it
                                **{"kms:ViaService": f"lambda.{REGION}.amazonaws.com"})
    # and the attach cap still comes from the kept denies, not the dropped statements
    assert generated_runner.may("iam:AttachRolePolicy", role, **{"iam:PolicyARN": f"{IAM}:policy/buldoz-test/bdzt-p"})
    assert not generated_runner.may("iam:AttachRolePolicy", role, **{"iam:PolicyARN": f"{IAM}:policy/other"})


def test_g1_works_under_the_generated_documents(generated_runner):
    """test_g1_*_do_their_work's calls, generated mode: the G1 allows now come from the
    snapshot (runner_native_policy keeps NativeRead and its denies)."""
    group = f"{IAM}:group/buldoz-test/bdzt-g"
    acl = f"arn:aws:ec2:{REGION}:{ACCOUNT}:network-acl/acl-0123"
    assert generated_runner.may("iam:CreateUser", TEST_USER, **{"iam:PermissionsBoundary": CEILING_ARN})
    assert not generated_runner.may("iam:CreateUser", TEST_USER)  # TestUsersBounded, kept
    for action in ("iam:TagUser", "iam:PutUserPolicy", "iam:DeleteUserPolicy", "iam:CreateAccessKey",
                   "iam:UpdateAccessKey", "iam:DeleteAccessKey", "iam:DeleteLoginProfile", "iam:DeleteUser",
                   "iam:GetUser", "iam:ListAccessKeys", "iam:ListGroupsForUser"):
        assert generated_runner.may(action, TEST_USER), action
    assert generated_runner.may("iam:PutUserPermissionsBoundary", TEST_USER,
                                **{"iam:PermissionsBoundary": CEILING_ARN})
    for action in ("iam:CreateGroup", "iam:PutGroupPolicy", "iam:AddUserToGroup", "iam:RemoveUserFromGroup",
                   "iam:DeleteGroupPolicy", "iam:DeleteGroup", "iam:GetGroup"):
        assert generated_runner.may(action, group), action
    # a key's user is a reference (user/**): the test path is the bound, not the prefix; every
    # user there is bounded and inert (EveryNewRoleAndUserBounded, TestUsersNeverAct)
    assert generated_runner.may("iam:CreateAccessKey", f"{IAM}:user/buldoz-test/someone")
    assert not generated_runner.may("iam:CreateAccessKey", f"{IAM}:user/someone")
    assert not generated_runner.may("iam:AttachGroupPolicy", group,
                                    **{"iam:PolicyARN": "arn:aws:iam::aws:policy/AdministratorAccess"})
    assert generated_runner.may("ec2:CreateTags", acl, **{"ec2:CreateAction": "CreateNetworkAcl"})
    assert generated_runner.may("ec2:CreateNetworkAcl", f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpc/vpc-1")
    assert generated_runner.may("ec2:ReplaceNetworkAclEntry", acl)
    assert generated_runner.may("ses:CreateReceiptRule") and generated_runner.may("ses:UpdateReceiptRule")
    assert not generated_runner.may("ses:SetActiveReceiptRuleSet")
    assert not generated_runner.may("ses:CreateReceiptRule", **{"aws:RequestedRegion": "eu-west-1"})
    cluster = f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster:bdzt-docdb"
    assert generated_runner.may("rds:CreateDBCluster", cluster)
    assert generated_runner.may("rds:CreateDBCluster", f"arn:aws:rds:{REGION}:{ACCOUNT}:subgrp:default")
    assert generated_runner.may("rds:CreateDBCluster", f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster-pg:default.docdb5.0")
    assert not generated_runner.may("rds:DeleteDBCluster", f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster:someones")
    # the janitor's listers (NativeRead, kept)
    assert generated_runner.may("iam:ListGroups") and generated_runner.may("ses:DescribeActiveReceiptRuleSet")


def test_a1_works_under_the_generated_documents(generated_runner):
    """Batch A1's calls (buldoz-aws#37), generated mode: the denials of the 12-23 batch run
    under the pre-A1 snapshot (CreateTags on route-table/*, internet-gateway/*, elastic-ip/*,
    key-pair/*, vpc-endpoint/*; AuthorizeSecurityGroupEgress) are granted now, by type."""
    ec2 = f"arn:aws:ec2:{REGION}:{ACCOUNT}"
    for kind, create in [("route-table", "CreateRouteTable"), ("internet-gateway", "CreateInternetGateway"),
                         ("elastic-ip", "AllocateAddress"), ("key-pair", "CreateKeyPair"),
                         ("key-pair", "ImportKeyPair"), ("vpc-endpoint", "CreateVpcEndpoint"),
                         ("launch-template", "CreateLaunchTemplate")]:
        assert generated_runner.may("ec2:CreateTags", f"{ec2}:{kind}/*", **{"ec2:CreateAction": create}), kind
    assert generated_runner.may("ec2:AuthorizeSecurityGroupEgress", f"{ec2}:security-group/sg-1")
    assert generated_runner.may("ec2:CreateRoute", f"{ec2}:route-table/rtb-1")
    assert generated_runner.may("ec2:AssociateRouteTable", f"{ec2}:subnet/subnet-1")
    assert generated_runner.may("ec2:AttachInternetGateway", f"{ec2}:vpc/vpc-1")
    assert generated_runner.may("ec2:DeleteVpcEndpoints", f"{ec2}:vpc-endpoint/vpce-1")
    assert generated_runner.may("ec2:ModifyLaunchTemplate", f"{ec2}:launch-template/lt-1")
    assert generated_runner.may("lambda:GetEventSourceMapping", "*",  # the 12-21 trial's denial
                                **{"lambda:FunctionArn": f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:bdzt-f"})
    assert not generated_runner.may("ec2:CreateRouteTable", f"arn:aws:ec2:eu-west-1:{ACCOUNT}:vpc/vpc-1",
                                    **{"aws:RequestedRegion": "eu-west-1"})


def test_the_12_23_denials_are_granted_under_the_generated_documents(generated_runner):
    """The real-AWS denials of 12-23 under the generated documents: Get and Delete of an
    event source mapping being deleted or gone (no lambda:FunctionArn in the request: Get
    unscoped, Delete ArnLikeIfExists), A1's CreateVpcEndpoint on a gateway endpoint's
    route tables (and the interface attachments, ModifyVpcEndpoint's too) and
    DisassociateRouteTable on the subnet."""
    function = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:bdzt-f"
    assert generated_runner.may("lambda:GetEventSourceMapping", "*")
    assert generated_runner.may("lambda:DeleteEventSourceMapping", "*")
    assert generated_runner.may("lambda:DeleteEventSourceMapping", "*", **{"lambda:FunctionArn": function})
    assert generated_runner.may("lambda:UpdateEventSourceMapping", "*", **{"lambda:FunctionArn": function})
    assert not generated_runner.may("lambda:UpdateEventSourceMapping", "*")  # Update sends the function
    ec2 = f"arn:aws:ec2:{REGION}:{ACCOUNT}"
    for action in ("ec2:CreateVpcEndpoint", "ec2:ModifyVpcEndpoint"):
        for attachment in ("route-table/rtb-1", "subnet/subnet-1", "security-group/sg-1"):
            assert generated_runner.may(action, f"{ec2}:{attachment}"), (action, attachment)
    assert generated_runner.may("ec2:DisassociateRouteTable", f"{ec2}:subnet/subnet-1")
    assert generated_runner.may("ec2:DisassociateRouteTable", f"{ec2}:route-table/rtb-1")
    assert not generated_runner.may("ec2:CreateVpcEndpoint", f"arn:aws:ec2:eu-west-1:{ACCOUNT}:route-table/rtb-1",
                                    **{"aws:RequestedRegion": "eu-west-1"})


def test_the_runner_still_works_under_the_generated_documents(generated_runner):
    """test_the_bounded_roles_still_do_their_work's runner lines, generated mode."""
    assert generated_runner.may("iam:CreateRole", ROLE + "bdzt-role", **{"iam:PermissionsBoundary": CEILING_ARN})
    assert generated_runner.may("iam:PutRolePolicy", ROLE + "bdzt-role")
    assert generated_runner.may("iam:PassRole", ROLE + "bdzt-role", **{"iam:PassedToService": "lambda.amazonaws.com"})
    assert generated_runner.may("iam:PassRole", ROLE + "bdzt-node", **{"iam:PassedToService": "eks.amazonaws.com"})
    assert generated_runner.may("sqs:CreateQueue", f"arn:aws:sqs:{REGION}:{ACCOUNT}:bdzt-q")
    assert generated_runner.may("s3:CreateBucket", "arn:aws:s3:::bdzt-bucket")
    assert generated_runner.may("kms:CreateKey")
    assert generated_runner.may("lambda:CreateFunction", f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:bdzt-f")
    assert generated_runner.may("lambda:AddPermission", f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:bdzt-f",
                                **{"lambda:Principal": "sqs.amazonaws.com"})
    assert generated_runner.may("secretsmanager:GetSecretValue", SECRET)  # the kept infra statements
    assert generated_runner.may("logs:PutLogEvents", f"{LOG_GROUP}:log-stream:s")
    assert generated_runner.may("codebuild:BatchGetBuilds", NIGHTLY)
    assert generated_runner.may("scheduler:GetSchedule", DEPLOY_SCHEDULE)
    assert generated_runner.may("iam:ListInstanceProfilesForRole", ROLE + "bdzt-role")  # the janitor's (kept)
    assert generated_runner.may("ec2:RunInstances")  # Phase A untouched by the mode
    assert not generated_runner.may("sqs:CreateQueue", f"arn:aws:sqs:eu-west-1:{ACCOUNT}:bdzt-q",
                                    **{"aws:RequestedRegion": "eu-west-1"})
    assert not generated_runner.may("s3:DeleteObject",  # the */* delete cannot touch the state
                                    f"arn:aws:s3:::buldoz-bootstrap-state-{ACCOUNT}/test-infra/state")

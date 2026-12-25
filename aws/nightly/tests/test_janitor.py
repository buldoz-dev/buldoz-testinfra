"""janitor.py: aws-nuke's configuration (every protected object of the account
kept, by either filter layer alone), the guard, the run with a fake aws-nuke,
the pinned download; on Floci, a real aws-nuke dry run (BULDOZ_TEST_AWS_NUKE)."""

from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import io
import json
import os
import re
import secrets
import tarfile
from pathlib import Path
from typing import Any

import janitor
import policies
import pytest
import sweep
import yaml

ACCOUNT, REGION = "123456789012", "eu-north-1"
INFRA = Path(__file__).resolve().parents[2]


# ---- aws-nuke's filters, as libnuke 1.3 applies them (no filter groups): the
# __global__ filters and the type's, OR'd; a filter without property matches the
# object's name ("legacy string"); a missing property is "".

def _match(f: dict[str, Any], value: str) -> bool:
    kind, want = f.get("type", "exact"), f["value"]
    hit = {"exact": value == want, "contains": want in value, "prefix": value.startswith(want),
           "suffix": value.endswith(want), "glob": fnmatch.fnmatchcase(value, want),
           "regex": re.search(want, value) is not None}[kind]
    return hit != bool(f.get("invert"))


def kept(filters: dict[str, list[dict[str, Any]]], obj: dict[str, Any]) -> bool:
    for f in filters.get("__global__", []) + filters.get(obj["type"], []):
        if _match(f, obj["props"].get(f["property"], "") if f.get("property") else obj["name"]):
            return True
    return False


def obj(kind: str, name: str, **props: str) -> dict[str, Any]:
    return {"type": kind, "name": name, "props": props}


def role(name: str, path: str = "/", **tags: str) -> list[dict[str, Any]]:
    """A role as aws-nuke lists it, with an attachment and an inline policy of its own."""
    return [obj("IAMRole", name, Name=name, Path=path, **{f"tag:{k}": v for k, v in tags.items()}),
            obj("IAMRolePolicyAttachment", f"{name} -> SomePolicy", RoleName=name, RolePath=path,
                PolicyName="SomePolicy", PolicyArn=f"arn:aws:iam::{ACCOUNT}:policy/SomePolicy",
                **{f"tag:role:{k}": v for k, v in tags.items()}),
            obj("IAMRolePolicy", f"{name} -> inline", PolicyName="inline", **{"role:RoleName": name, "role:Path": path},
                **{f"tag:role:{k}": v for k, v in tags.items()})]


def policy(name: str, path: str) -> dict[str, Any]:
    arn = f"arn:aws:iam::{ACCOUNT}:policy{path}{name}"
    return obj("IAMPolicy", arn, Name=name, Path=path, ARN=arn)


CFN = {"tag:aws:cloudformation:stack-name": "buldoz-bootstrap"}
TEST_INFRA = {"tag:buldoz:stack": "test-infra", "tag:buldoz:managed-by": "m2gza2chktjdn7z6vmuvdztsad"}

# Everything the test account holds that is not the tests' (read with the reader
# role on 12-16/12-17, account id replaced), as aws-nuke lists it.
PROTECTED = [
    # the account's own roles (project account, Organization member, AWS services, console)
    *role("AccountFullAccessRole", "/managed/"),
    *role("AWSManagedAccountManagementAccessRole", "/managed/"),
    *role("AWSManagedAdvancedFeaturesActivationRole", "/managed/"),
    *role("AWSReservedSSM_DefaultHostManagement_eu-north-1", "/aws-reserved/ssm.amazonaws.com/"),
    *role("AWSServiceRoleForOrganizations", "/aws-service-role/organizations.amazonaws.com/"),
    *role("AWSServiceRoleForSupport", "/aws-service-role/support.amazonaws.com/"),
    *role("AWSServiceRoleForBudgetsSpendLimitMember", "/aws-service-role/spendlimit_member.budgets.amazonaws.com/"),
    *role("AWSReservedSSO_AdministratorAccess_0123456789abcdef", "/aws-reserved/sso.amazonaws.com/eu-north-1/"),
    *role("OrganizationAccountAccessRole"),
    *role("CloudFormationRoleManager-eu-north-1-stack"),
    # the bootstrap stack (bootstrap.cfn.yaml) and what the console made for it
    *role("buldoz-bootstrap-deploy"),
    *role("buldoz-bootstrap-reader"),
    policy("buldoz-bootstrap-ceiling", "/"),
    obj("S3Bucket", f"s3://buldoz-bootstrap-state-{ACCOUNT}", Name=f"buldoz-bootstrap-state-{ACCOUNT}", **CFN),
    obj("S3Bucket", "s3://cf-templates-abcdefghijkl-eu-north-1", Name="cf-templates-abcdefghijkl-eu-north-1"),
    obj("CodeBuildProject", "buldoz-bootstrap-deploy", ProjectName="buldoz-bootstrap-deploy", **CFN),
    obj("CloudWatchLogsLogGroup", "/buldoz/buldoz-bootstrap-deploy", Name="/buldoz/buldoz-bootstrap-deploy", **CFN),
    obj("SecretsManagerSecret", f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:buldoz-bootstrap/github-app-AbC123",
        Name="buldoz-bootstrap/github-app", **CFN),
    obj("BudgetsBudget", "buldoz-bootstrap-cost", Name="buldoz-bootstrap-cost", BudgetType="COST"),
    # the Buldoz stack test-infra (main.py), under the tests' own path
    *role(f"{policies.INFRA}-runner", policies.ROLE_PATH, **{"buldoz:stack": "test-infra"}),
    *role(policies.SCHEDULER_ROLE, policies.ROLE_PATH),
    policy(f"{policies.INFRA}-runner", policies.ROLE_PATH),
    policy(f"{policies.INFRA}-runner-infra", policies.ROLE_PATH),
    policy(policies.SCHEDULER_ROLE, policies.ROLE_PATH),
    obj("CodeBuildProject", policies.NIGHTLY_PROJECT, ProjectName=policies.NIGHTLY_PROJECT, **TEST_INFRA),
    obj("CloudWatchLogsLogGroup", f"/buldoz/{policies.INFRA}", Name=f"/buldoz/{policies.INFRA}", **TEST_INFRA),
    obj("SchedulerSchedule", f"{policies.INFRA}-deploy", Name=f"{policies.INFRA}-deploy", GroupName="default"),
    # the default VPC and its parts, AWS's keys, keys already scheduled for deletion
    obj("EC2VPC", "vpc-0a320093ae9384288", ID="vpc-0a320093ae9384288", IsDefault="true"),
    obj("EC2Subnet", "subnet-0dc2fc380388098dd", DefaultForAz="true", DefaultVPC="true",
        VpcID="vpc-0a320093ae9384288"),
    obj("EC2SecurityGroup", "sg-03712588527d63736", ID="sg-03712588527d63736", Name="default"),
    obj("EC2SecurityGroup", "sg-05634d5718bcf27bc", ID="sg-05634d5718bcf27bc", Name="default"),  # a test VPC's
    obj("EC2InternetGateway", "igw-0f0e8d7c6b5a49382", DefaultVPC="true", OwnerID=ACCOUNT),
    obj("EC2InternetGatewayAttachment", "igw-0f0e8d7c6b5a49382 -> vpc-0a320093ae9384288", DefaultVPC="true"),
    obj("EC2RouteTable", "rtb-07a65b43c21d09876", DefaultVPC="true", OwnerID=ACCOUNT,
        vpcID="vpc-0a320093ae9384288"),
    obj("KMSKey", "08fa4d14-118d-46b7-8a61-0c1a7cd6b119", Manager="AWS", State="Enabled",
        Alias="alias/aws/secretsmanager"),
    obj("KMSKey", "8854763a-d713-44bb-88cb-3daea7ca2985", Manager="CUSTOMER", State="PendingDeletion"),
    # the bootstrap's GitHub OIDC provider (bootstrap.cfn.yaml BatchStarterRole's trust)
    obj("IAMOpenIDConnectProvider", f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com",
        Arn=f"arn:aws:iam::{ACCOUNT}:oidc-provider/token.actions.githubusercontent.com"),
]

# What the tests leave (the night of 12-16 left these kinds), to be removed.
LEFT_BY_TESTS = [
    obj("SQSQueue", f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/bdztkit-20df0e-77a772ad",
        QueueURL=f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/bdztkit-20df0e-77a772ad",
        **{"tag:buldoz:managed-by": "buldoznightlytests22222222", "tag:buldoz:stack": "kit-plan"}),
    obj("SNSTopic", f"TopicARN: arn:aws:sns:{REGION}:{ACCOUNT}:bdztkit-3f74f8-24a6bb3e",
        TopicARN=f"arn:aws:sns:{REGION}:{ACCOUNT}:bdztkit-3f74f8-24a6bb3e"),
    obj("S3Bucket", "s3://bdztkit-738b8d-545c3823", Name="bdztkit-738b8d-545c3823"),
    *role("worker-bdzt1a2b3c4d", policies.ROLE_PATH, **{"buldoz:stack": "net-bdzt1a2b3c4d"}),
    policy("bdzt-policy-1a2b", policies.ROLE_PATH),
    obj("CloudWatchLogsLogGroup", "/bdzt/infra-1a2b", Name="/bdzt/infra-1a2b"),
    obj("SecretsManagerSecret", f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:bdzt-s-1a2b-XyZ123",
        Name="bdzt-s-1a2b"),
    obj("CodeBuildProject", "bdzt-project-1a2b", ProjectName="bdzt-project-1a2b"),
    obj("SchedulerSchedule", "bdzt-schedule-1a2b", Name="bdzt-schedule-1a2b", GroupName="default"),
    obj("BudgetsBudget", "bdzt-budget-1a2b", Name="bdzt-budget-1a2b"),
    obj("EC2VPC", "vpc-02caac6d45d4a73c1", ID="vpc-02caac6d45d4a73c1", IsDefault="false",
        **{"tag:buldoz:stack": "net-bdzte0e2290e"}),
    obj("EC2Subnet", "subnet-58614c58", DefaultForAz="false", DefaultVPC="false", VpcID="vpc-02caac6d45d4a73c1"),
    obj("EC2SecurityGroup", "sg-2020c351deda5f671", ID="sg-2020c351deda5f671", Name="web-bdzt1a2b"),
    obj("KMSKey", "1f995da7-fcf5-4a61-86ed-80d39b832a91", Manager="CUSTOMER", State="Enabled"),
    # as aws-nuke v3.69.1 lists them (checked on Floci, 12-17)
    obj("LambdaFunction", "fn-bdzt1a2b3c4d", Name="fn-bdzt1a2b3c4d", **{"tag:buldoz:stack": "fn-bdzt1a2b3c4d"}),
    obj("LambdaEventSourceMapping", "ea5beb5f-eddc-4108-bcdd-5bc23261f3d3",
        UUID="ea5beb5f-eddc-4108-bcdd-5bc23261f3d3", State="Enabled",
        FunctionArn=f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:fn-bdzt1a2b3c4d",
        EventSourceArn=f"arn:aws:sqs:{REGION}:{ACCOUNT}:jobs-bdzt1a2b3c4d"),
    # named like test-infra but not test-infra's (security review of 12-17: the janitor
    # kept anything containing "buldoz-nightly", a place to hide a test object)
    *role(f"bdzt-{policies.RUNNER_ROLE}", policies.ROLE_PATH),
    policy(f"{policies.RUNNER_ROLE}-bdzt", policies.ROLE_PATH),
    obj("CodeBuildProject", f"{policies.NIGHTLY_PROJECT}-bdzt", ProjectName=f"{policies.NIGHTLY_PROJECT}-bdzt"),
    obj("SQSQueue", f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/bdzt-buldoz-nightly",
        QueueURL=f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/bdzt-buldoz-nightly"),
    # Phase A, A1 networking (ids, no name: the allowlist and the sweep's tags bound them)
    obj("EC2InternetGateway", "igw-0a1b2c3d4e5f60718", DefaultVPC="false", OwnerID=ACCOUNT),
    obj("EC2InternetGatewayAttachment", "igw-0a1b2c3d4e5f60718 -> vpc-02caac6d45d4a73c1", DefaultVPC="false"),
    obj("EC2RouteTable", "rtb-0c9d8e7f6a5b43210", DefaultVPC="false", OwnerID=ACCOUNT,
        vpcID="vpc-02caac6d45d4a73c1"),
    obj("EC2Address", "eipalloc-0b2c3d4e5f6a70819", AllocationID="eipalloc-0b2c3d4e5f6a70819"),
    obj("EC2VPCEndpoint", "vpce-0d4e5f6a7b8c90213"),
    obj("EC2KeyPair", "bdzt-key-1a2b", Name="bdzt-key-1a2b", KeyType="ed25519"),
    obj("EC2LaunchTemplate", "bdzt-lt-1a2b", Name="bdzt-lt-1a2b"),
    # Phase A, compute and load balancing (A4, A5)
    obj("EC2Instance", "i-0e5f6a7b8c9d01324", Identifier="i-0e5f6a7b8c9d01324", InstanceState="running"),
    obj("EC2NATGateway", "nat-0f6a7b8c9d0e12435"),
    obj("AutoScalingGroup", "bdzt-asg-1a2b", Name="bdzt-asg-1a2b"),
    obj("ELBv2", "bdzt-alb-1a2b", Name="bdzt-alb-1a2b",
        ARN=f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/bdzt-alb-1a2b/0123456789abcdef"),
    obj("ELBv2TargetGroup", "bdzt-tg-1a2b", IsLoadBalanced="true",
        ARN=f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/bdzt-tg-1a2b/0123456789abcdef"),
    obj("ELBv2ListenerRule", "bdzt-alb-1a2b -> rule-arn", LoadBalancerName="bdzt-alb-1a2b"),
    # Phase A, A2 (IAM additions, alias, parameter, subscription, rule, alarm, ECR, DynamoDB)
    obj("IAMInstanceProfile", "bdzt-profile-1a2b", Name="bdzt-profile-1a2b", Path=policies.ROLE_PATH),
    obj("IAMInstanceProfileRole", "bdzt-profile-1a2b -> worker-bdzt1a2b3c4d",
        InstanceProfile="bdzt-profile-1a2b", InstanceRole="worker-bdzt1a2b3c4d",
        **{"role:Path": policies.ROLE_PATH}),
    obj("IAMOpenIDConnectProvider", f"arn:aws:iam::{ACCOUNT}:oidc-provider/bdzt-issuer-1a2b.example.com",
        Arn=f"arn:aws:iam::{ACCOUNT}:oidc-provider/bdzt-issuer-1a2b.example.com"),
    obj("KMSAlias", "alias/bdzt-a1", Name="alias/bdzt-a1", TargetKeyID="1f995da7-fcf5-4a61-86ed-80d39b832a91"),
    obj("SSMParameter", "bdzt-p1", Name="bdzt-p1"),
    obj("SNSSubscription", f"Owner: {ACCOUNT} ARN: arn:aws:sns:{REGION}:{ACCOUNT}:bdztkit-3f74f8-24a6bb3e:5f2a...",
        TopicARN=f"arn:aws:sns:{REGION}:{ACCOUNT}:bdztkit-3f74f8-24a6bb3e",
        ARN=f"arn:aws:sns:{REGION}:{ACCOUNT}:bdztkit-3f74f8-24a6bb3e:5f2a0d14-118d-46b7-8a61-0c1a7cd6b119"),
    obj("CloudWatchEventsRule", "Rule: bdzt-rule-1a2b", Name="bdzt-rule-1a2b", EventBusName="default"),
    obj("CloudWatchEventsTarget", "Rule: bdzt-rule-1a2b Target ID: t1", Name="bdzt-rule-1a2b", TargetID="t1"),
    obj("CloudWatchAlarm", "bdzt-alarm-1a2b", Name="bdzt-alarm-1a2b"),
    obj("ECRRepository", "Repository: bdzt-repo-1a2b"),  # no name property (v3.69.1): the legacy string
    obj("DynamoDBTable", "bdzt-table-1a2b", Name="bdzt-table-1a2b", Identifier="bdzt-table-1a2b"),
    # Phase A, A3/A4 containers and APIs (API ids are generated and carry no name)
    obj("ECSCluster", f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/bdzt-c1",
        ARN=f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/bdzt-c1"),
    obj("ECSService", f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/bdzt-c1/web -> arn:...:cluster/bdzt-c1",
        ServiceARN=f"arn:aws:ecs:{REGION}:{ACCOUNT}:service/bdzt-c1/web",
        ClusterARN=f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/bdzt-c1"),
    obj("ECSTaskDefinition", f"arn:aws:ecs:{REGION}:{ACCOUNT}:task-definition/bdzt-task-1a2b:3",
        Name="bdzt-task-1a2b", Status="ACTIVE"),
    obj("APIGatewayRestAPI", "a1b2c3d4e5", APIID="a1b2c3d4e5", Name="bdzt-api-1a2b"),
    obj("APIGatewayV2API", "f6a7b8c9d0", APIID="f6a7b8c9d0", Name="bdzt-http-1a2b", ProtocolType="HTTP"),
    # Phase A, A4 DNS, certificates, edge, Cognito
    obj("Route53HostedZone", "bdzt-e0e229.aws-test.example.", ID="Z0123456789ABCDEFGHIJ",
        Name="bdzt-e0e229.aws-test.example."),
    obj("Route53ResourceRecordSet", "www.bdzt-e0e229.aws-test.example.",
        HostedZoneName="bdzt-e0e229.aws-test.example.", Name="www.bdzt-e0e229.aws-test.example.", Type="A"),
    obj("ACMCertificate", f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/0d14118d-46b7-8a61-0c1a-7cd6b1191f99",
        ARN=f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/0d14118d-46b7-8a61-0c1a-7cd6b1191f99",
        DomainName="bdzt-x.aws-test.example", Status="ISSUED"),
    obj("CloudFrontDistribution", "E2ABCDEFGHIJKL", ID="E2ABCDEFGHIJKL", Status="Deployed"),
    obj("CloudFrontOriginAccessControl", "E3ABCDEFGHIJKL", ID="E3ABCDEFGHIJKL"),
    obj("CognitoUserPool", "bdzt-pool-1a2b", Name="bdzt-pool-1a2b", ID=f"{REGION}_aBcDeFgHi"),
    obj("CognitoUserPoolClient", "7g8h9i0j1k2l3m4n5o6p", ID="7g8h9i0j1k2l3m4n5o6p", Name="bdzt-client-1a2b",
        UserPoolName="bdzt-pool-1a2b"),
    # Phase A, A5 costly (RDS, EKS)
    obj("RDSInstance", "bdzt-db-1a2b", Identifier="bdzt-db-1a2b", Engine="postgres"),
    obj("RDSDBSubnetGroup", "bdzt-subnets-1a2b", Name="bdzt-subnets-1a2b"),
    obj("EKSCluster", "bdzt-eks-1a2b", Name="bdzt-eks-1a2b"),
    obj("EKSNodegroup", "bdzt-eks-1a2b:ng-1", Cluster="bdzt-eks-1a2b", Profile="ng-1"),
    # G1 (buldoz-aws#39), as aws-nuke v3.69.1 lists them (resources/iam-user*.go, iam-group*.go,
    # ses-receiptrulesets.go, ec2-network-acls.go, docdb-cluster.go)
    obj("IAMUser", "bdztkit-1a2b-user", Name="bdztkit-1a2b-user", Path=policies.ROLE_PATH, HasPermissionBoundary="true",
        PermissionBoundaryARN=f"arn:aws:iam::{ACCOUNT}:policy/buldoz-bootstrap-ceiling",  # the boundary keeps nothing
        **{"tag:buldoz:stack": "kit-1a2b"}),
    obj("IAMUserAccessKey", "bdztkit-1a2b-user -> AKIAEXAMPLE1A2B", UserName="bdztkit-1a2b-user",
        AccessKeyID="AKIAEXAMPLE1A2B"),
    obj("IAMUserPolicy", "bdztkit-1a2b-user -> read-logs"),  # no properties: the legacy string
    obj("IAMUserPolicyAttachment", "bdztkit-1a2b-user -> bdzt-policy-1a2b", UserName="bdztkit-1a2b-user",
        PolicyName="bdzt-policy-1a2b", PolicyArn=f"arn:aws:iam::{ACCOUNT}:policy/buldoz-test/bdzt-policy-1a2b"),
    obj("IAMUserGroupAttachment", "bdztkit-1a2b-user -> bdztkit-1a2b-group", UserName="bdztkit-1a2b-user",
        GroupName="bdztkit-1a2b-group"),
    obj("IAMGroup", "bdztkit-1a2b-group", Name="bdztkit-1a2b-group", Path=policies.ROLE_PATH, ID="AGPAEXAMPLE"),
    obj("IAMGroupPolicy", "bdztkit-1a2b-group -> read-logs"),
    obj("IAMGroupPolicyAttachment", "bdztkit-1a2b-group -> bdzt-policy-1a2b", GroupName="bdztkit-1a2b-group",
        PolicyName="bdzt-policy-1a2b", PolicyArn=f"arn:aws:iam::{ACCOUNT}:policy/buldoz-test/bdzt-policy-1a2b"),
    obj("SESReceiptRuleSet", "bdztkit-1a2b-ruleset"),  # no properties: the legacy string
    obj("EC2NetworkACL", "acl-0a1b2c3d4e5f60718", ID="acl-0a1b2c3d4e5f60718", OwnerID=ACCOUNT,
        **{"tag:buldoz:stack": "kit-1a2b"}),
    obj("DocDBCluster", "bdztkit-1a2b-docdb", ID="bdztkit-1a2b-docdb", DeletionProtection="false"),
]

# Outside the runner's reach (no test prefix, another path): the scope keeps them.
OUT_OF_SCOPE = [
    obj("SQSQueue", f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/someone-else",
        QueueURL=f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/someone-else"),
    *role("someones-role", "/team/"),
    policy("someones-policy", "/"),
    obj("SchedulerSchedule", "bdzt-elsewhere", Name="bdzt-elsewhere", GroupName="team"),
    obj("LambdaFunction", "someones-fn", Name="someones-fn"),
    obj("LambdaEventSourceMapping", "0b9e5c1e-0000-4000-8000-000000000000", UUID="0b9e5c1e-0000-4000-8000-000000000000",
        FunctionArn=f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:someones-fn"),
    # Phase A: the delegated validation subdomain's zone and records (plan § Phase A, A4:
    # the one Route 53 zone that must survive every night), and other unprefixed names
    obj("Route53HostedZone", "aws-test.example.", ID="Z9876543210JIHGFEDCBA", Name="aws-test.example."),
    obj("Route53ResourceRecordSet", "aws-test.example.", HostedZoneName="aws-test.example.",
        Name="aws-test.example.", Type="NS"),
    obj("ECRRepository", "Repository: someones-repo"),  # the legacy string: no name property
    obj("SSMParameter", "prod-config", Name="prod-config"),
    obj("IAMInstanceProfile", "someones-profile", Name="someones-profile", Path="/"),
    obj("RDSInstance", "someones-db", Identifier="someones-db"),
    obj("AutoScalingGroup", "someones-asg", Name="someones-asg"),
    obj("EKSNodegroup", "someones-eks:ng-1", Cluster="someones-eks", Profile="ng-1"),
    obj("IAMOpenIDConnectProvider", f"arn:aws:iam::{ACCOUNT}:oidc-provider/accounts.example.com",
        Arn=f"arn:aws:iam::{ACCOUNT}:oidc-provider/accounts.example.com"),
    # G1: users and groups without the prefix or outside the test path, others' rule sets, clusters
    obj("IAMUser", "admin", Name="admin", Path="/"),
    obj("IAMUser", "bdzt-elsewhere", Name="bdzt-elsewhere", Path="/team/"),
    obj("IAMUserAccessKey", "admin -> AKIAEXAMPLEADMIN", UserName="admin", AccessKeyID="AKIAEXAMPLEADMIN"),
    obj("IAMUserPolicy", "admin -> inline"),
    obj("IAMUserGroupAttachment", "admin -> admins", UserName="admin", GroupName="admins"),
    obj("IAMGroup", "admins", Name="admins", Path="/", ID="AGPAEXAMPLE2"),
    obj("IAMGroupPolicyAttachment", "admins -> AdministratorAccess", GroupName="admins",
        PolicyName="AdministratorAccess", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess"),
    obj("SESReceiptRuleSet", "inbound-mail"),
    obj("DocDBCluster", "someones-docdb", ID="someones-docdb", DeletionProtection="true"),
]


@pytest.fixture(scope="module")
def config() -> dict[str, Any]:
    return janitor.nuke_config(ACCOUNT, REGION)


def test_the_config_names_this_account_alone(config):
    assert list(config["accounts"]) == [ACCOUNT]
    assert config["bypass-alias-check-accounts"] == [ACCOUNT]  # the account has no alias
    assert config["blocklist"] and ACCOUNT not in config["blocklist"]  # aws-nuke wants one
    assert config["regions"] == ["global", REGION]
    assert config["resource-types"] == {"includes": janitor.TYPES}
    assert "endpoints" not in config
    assert yaml.safe_load(json.dumps(config)) == config  # aws-nuke reads YAML: JSON is YAML
    for filters in config["accounts"][ACCOUNT]["filters"].values():
        for f in filters:  # libnuke type-asserts value as a string and invert as a bool
            assert isinstance(f["value"], str) and isinstance(f.get("invert", False), bool), f
            assert f["type"] in ("exact", "contains", "prefix"), f


@pytest.mark.parametrize("item", PROTECTED, ids=lambda o: f"{o['type']}:{o['name']}")
def test_every_protected_object_is_kept_by_the_allowlist_alone(item, config):
    assert kept(janitor.protected_filters(), item)
    assert kept(config["accounts"][ACCOUNT]["filters"], item)
    assert janitor.guard({**item, "state": "new"}), "the guard refuses it too"


@pytest.mark.parametrize("item", [o for o in PROTECTED if o["type"] in janitor.NAME or o["type"] in janitor.PATH
                                  and not o["props"].get(janitor.PATH[o["type"]], "").startswith("/buldoz-test/")],
                         ids=lambda o: f"{o['type']}:{o['name']}")
def test_the_scope_alone_keeps_what_the_runner_cannot_reach(item):
    """Named types: no test prefix; IAM: outside the test path. What the scope
    cannot keep (test-infra under /buldoz-test/, EC2 and KMS) rests on the allowlist."""
    in_scope = item["type"] in janitor.NAME and policies.PREFIX in item["props"][janitor.NAME[item["type"]]]
    assert in_scope or kept(janitor.scope_filters(), item)


@pytest.mark.parametrize("item", OUT_OF_SCOPE, ids=lambda o: f"{o['type']}:{o['name']}")
def test_what_the_runner_cannot_delete_is_left_alone(item, config):
    assert kept(janitor.scope_filters(), item) and kept(config["accounts"][ACCOUNT]["filters"], item)


@pytest.mark.parametrize("item", LEFT_BY_TESTS, ids=lambda o: f"{o['type']}:{o['name']}")
def test_what_the_tests_leave_is_removed(item, config):
    assert not kept(config["accounts"][ACCOUNT]["filters"], item)
    assert janitor.guard({**item, "state": "new"}) is None
    assert item["type"] in janitor.TYPES


def test_every_type_left_by_the_tests_is_in_the_fixture():
    assert {o["type"] for o in LEFT_BY_TESTS} == set(janitor.TYPES)


class CfnLoader(yaml.SafeLoader):
    """``!Sub x`` → x, other short tags → None: enough to read the names."""


CfnLoader.add_multi_constructor(
    "!", lambda loader, suffix, node: loader.construct_scalar(node)
    if suffix == "Sub" and isinstance(node, yaml.ScalarNode) else None)

# bootstrap.cfn.yaml's named resources as aws-nuke lists them: (type, name property, how to show it)
CFN_TYPES = {"AWS::S3::Bucket": ("S3Bucket", "BucketName"), "AWS::IAM::Role": ("IAMRole", "RoleName"),
             "AWS::IAM::ManagedPolicy": ("IAMPolicy", "ManagedPolicyName"),
             "AWS::Logs::LogGroup": ("CloudWatchLogsLogGroup", "LogGroupName"),
             "AWS::CodeBuild::Project": ("CodeBuildProject", "Name"),
             "AWS::SecretsManager::Secret": ("SecretsManagerSecret", "Name")}


def test_every_named_resource_of_the_bootstrap_template_is_kept():
    """A resource added to the bootstrap later is kept too, or this fails."""
    template = yaml.load((INFRA / "bootstrap.cfn.yaml").read_text("utf-8"), Loader=CfnLoader)  # noqa: S506
    seen = 0
    for logical, resource in template["Resources"].items():
        kind = resource["Type"]
        if kind in ("AWS::S3::BucketPolicy",):
            continue
        if kind == "AWS::IAM::OIDCProvider":  # named by its URL, listed by its ARN
            url = resource["Properties"]["Url"].removeprefix("https://")
            item = obj("IAMOpenIDConnectProvider", f"arn:aws:iam::{ACCOUNT}:oidc-provider/{url}",
                       Arn=f"arn:aws:iam::{ACCOUNT}:oidc-provider/{url}")
            assert kept(janitor.protected_filters(), item), (logical, item)
            assert janitor.guard({**item, "state": "new"}), (logical, item)
            seen += 1
            continue
        assert kind in CFN_TYPES, f"{logical}: {kind} has no aws-nuke counterpart here: add it"
        nuke_type, prop = CFN_TYPES[kind]
        name = resource["Properties"][prop].replace("${AWS::AccountId}", ACCOUNT)
        prop_name = {"IAMRole": "Name", "IAMPolicy": "Name", "CodeBuildProject": "ProjectName"}.get(nuke_type, "Name")
        props = {prop_name: name, **({"Path": "/"} if nuke_type in janitor.PATH else {})}
        for item in ([o for o in role(name) if o["type"] in janitor.ROLE_NAME] if nuke_type == "IAMRole"
                     else [obj(nuke_type, name, **props)]):
            assert kept(janitor.protected_filters(), item), (logical, item)
            assert janitor.guard({**item, "state": "new"}), (logical, item)
            seen += 1
    assert seen >= 9


def test_the_store_id_is_test_infras():
    import deploy

    assert janitor.TEST_INFRA_STORE == deploy.STORE_ID


def test_every_write_statement_of_the_runner_has_its_types():
    """What the runner may create, the janitor removes: a new type under test
    needs its aws-nuke types in TYPES_BY_STATEMENT."""
    documents = [policies.runner_policy(account=ACCOUNT, region=REGION, secret_arn="arn:s", log_group="/l",
                                        ceiling_arn="arn:c"), policies.runner_infra_policy(account=ACCOUNT, region=REGION),
                 policies.runner_net_policy(account=ACCOUNT, region=REGION),
                 policies.runner_svc_policy(account=ACCOUNT, region=REGION),
                 policies.runner_edge_policy(account=ACCOUNT, region=REGION),
                 policies.runner_native_policy(account=ACCOUNT, region=REGION, ceiling_arn="arn:c")]
    reads = ("Get", "List", "Describe", "View", "BatchGet")
    not_types = {"CloudControl": "the same service permissions as the types",
                 "GitHubApp": "reads the App's key", "OwnLogs": "the job's own log streams",
                 "TestIamPassRole": "passing creates nothing",
                 "FunctionPermissionsForServices": "a function's permissions go with the function",
                 "MappingTags": "tags only",
                 "RegionalCreates": "creates what CertificatesUnderTest, CognitoUnderTest and EksUnderTest remove",
                 "GlobalCreates": "creates what ZonesUnderTest and CloudFrontUnderTest remove",
                 "EcsTaskDefinitionLifecycle": "deregisters what EcsUnderTest registers",
                 "NetworkAclVpcs": "CreateNetworkAcl's check on the VPC: creates what NetworkAclsUnderTest removes",
                 "DocDbDefaultGroups": "CreateDBCluster's check on the default groups: creates what "
                                       "DocDbClustersUnderTest removes"}
    writes = {s["Sid"] for d in documents for s in d["Statement"] if s["Effect"] == "Allow"
              and any(not a.split(":")[1].startswith(reads) for a in ([s["Action"]] if isinstance(s["Action"], str)
                                                                       else s["Action"]))}
    assert writes - set(not_types) == set(janitor.TYPES_BY_STATEMENT)


def test_the_runner_may_make_the_janitors_list_calls():
    """aws-nuke's list calls for the janitor's types (resources/*.go, v3.69.1)."""
    allowed = set(policies.READS) | set(policies.INFRA_READS) | set(policies.BUCKET_READS) \
        | set(policies.NET_READS) | set(policies.SVC_READS) | set(policies.EDGE_READS) | set(policies.NATIVE_READS)
    # G1 listers: users (GetUser for tags and boundary), keys, inline and attached policies,
    # memberships, groups; the rule sets and the active one (never deleted); network ACLs
    # (ec2:Describe*) and DocumentDB clusters (rds:Describe*, rds:ListTagsForResource)
    assert {"iam:ListUsers", "iam:GetUser", "iam:ListAccessKeys", "iam:ListUserTags", "iam:ListUserPolicies",
            "iam:ListAttachedUserPolicies", "iam:ListGroupsForUser", "iam:ListGroups", "iam:ListGroupPolicies",
            "iam:ListAttachedGroupPolicies", "ses:ListReceiptRuleSets", "ses:DescribeActiveReceiptRuleSet"} <= allowed
    # Phase A listers (wildcards where the family's reads are one pattern); API Gateway's
    # lister reads with apigateway:GET, granted on the region's paths (ApisUnderTest)
    assert {"autoscaling:Describe*", "elasticloadbalancing:Describe*", "rds:Describe*", "dynamodb:Describe*",
            "ecs:List*", "ecs:Describe*", "ssm:DescribeParameters", "ssm:ListTagsForResource",
            "sns:ListSubscriptions", "sns:GetSubscriptionAttributes", "events:ListRules",
            "events:ListTargetsByRule", "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource",
            "ecr:DescribeRepositories", "ecr:ListTagsForResource", "dynamodb:ListTables",
            "dynamodb:ListTagsOfResource", "route53:ListHostedZones", "route53:ListResourceRecordSets",
            "route53:ListTagsForResource", "acm:ListCertificates", "acm:ListTagsForCertificate",
            "cloudfront:ListDistributions", "cloudfront:ListTagsForResource", "cloudfront:ListOriginAccessControls",
            "cognito-idp:ListUserPools", "cognito-idp:ListTagsForResource", "cognito-idp:ListUserPoolClients",
            "rds:ListTagsForResource", "eks:ListClusters", "eks:ListNodegroups", "eks:DescribeNodegroup",
            "iam:ListOpenIDConnectProviders", "iam:ListOpenIDConnectProviderTags", "iam:ListInstanceProfiles",
            "iam:GetInstanceProfile"} <= allowed
    assert "apigateway:GET" in policies.APIGATEWAY_VERBS
    assert {"iam:ListAccountAliases", "ec2:Describe*", "sts:GetCallerIdentity", "iam:ListRoles", "iam:GetRole",
            "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:ListPolicies", "iam:GetPolicy",
            "kms:ListKeys", "kms:ListAliases", "kms:ListGrants", "sqs:ListQueues", "sqs:ListQueueTags",
            "sns:ListTopics", "sns:ListTagsForResource", "s3:ListAllMyBuckets", "s3:GetBucketTagging",
            "s3:GetBucketObjectLockConfiguration", "logs:DescribeLogGroups", "logs:ListTagsForResource",
            "logs:DescribeLogStreams", "secretsmanager:ListSecrets", "codebuild:ListProjects",
            "codebuild:BatchGetProjects", "scheduler:ListSchedules", "budgets:ViewBudget",
            "budgets:ListTagsForResource"} <= allowed
    # KMS reads not in READS are granted with the keys under test (region-bound)
    assert {"kms:DescribeKey", "kms:ListResourceTags", "kms:ScheduleKeyDeletion"} <= set(policies.KEYS_UNDER_TEST)


def test_the_ceiling_as_a_boundary_keeps_nothing_but_names_still_do():
    """A test user names the ceiling as its boundary (PermissionBoundaryARN): not a reason
    for the guard; the same ARN anywhere else, or another bootstrap name there, still is."""
    ceiling = f"arn:aws:iam::{ACCOUNT}:policy/buldoz-bootstrap-ceiling"
    user = {"type": "IAMUser", "name": "bdzt-u", "state": "new",
            "props": {"Name": "bdzt-u", "Path": policies.ROLE_PATH, "PermissionBoundaryARN": ceiling}}
    assert janitor.guard(user) is None
    assert janitor.guard({**user, "name": "buldoz-bootstrap-u"})
    assert janitor.guard({**user, "props": {**user["props"], "PermissionBoundaryARN": ceiling + "-x"}})
    assert janitor.guard({**user, "props": {**user["props"], "PolicyArn": ceiling}})


def test_users_are_deleted_with_their_boundary_on(config):
    """aws-nuke's IAMUser removes a user's permissions boundary before DeleteUser unless
    IgnorePermissionBoundary is set; the ceiling's BoundariesStay denies that call (and
    DeleteUser does not need it)."""
    assert config["settings"] == {"IAMUser": {"IgnorePermissionBoundary": True}}
    assert "iam:DeleteUserPermissionsBoundary" in policies.ESCALATION


def test_an_emulator_endpoint_must_be_local():
    config = janitor.nuke_config(ACCOUNT, REGION, endpoint="http://127.0.0.1:19566")
    assert config["regions"] == [REGION]
    services = config["endpoints"][0]["services"]
    assert services[-1]["service"] == "" and {s["url"] for s in services} == {"http://127.0.0.1:19566"}
    with pytest.raises(janitor.JanitorError, match="local emulator"):
        janitor.nuke_config(ACCOUNT, REGION, endpoint="https://sqs.eu-north-1.amazonaws.com")


# ---- aws-nuke's output (JSON log lines, as v3.69.1 prints them)


def line(**fields: Any) -> str:
    return json.dumps({"level": "info", "time": "2026-12-17T21:33:50+01:00", **fields})


def item_line(kind: str, name: str, state: str, msg: str, **props: str) -> str:
    return line(type=kind, name=name, owner=REGION, state=state, msg=msg, **{f"prop:{k}": v for k, v in props.items()})


QUEUE = f"https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/bdzt-q1"
DRY_RUN = "\n".join([
    line(component="libnuke", msg="aws-nuke - v3.69.1 - 3abbf69"),
    line(msg="starting scan for resources", component="libnuke"),
    item_line("SQSQueue", QUEUE, "new", "would remove", QueueURL=QUEUE),
    item_line("IAMRole", "bdzt-r1", "new", "would remove", Name="bdzt-r1", Path="/buldoz-test/"),
    item_line("IAMRole", "buldoz-nightly-runner", "filtered", "filtered: filtered by config",
              Name="buldoz-nightly-runner", Path="/buldoz-test/"),
    item_line("KMSKey", "k-aws", "filtered", "filtered: cannot delete AWS managed key", Manager="AWS"),
    line(level="error", msg="failed to list attached policies for role buldoz-bootstrap-deploy: AccessDenied: "
                            "explicit deny in a permissions boundary"),
    line(level="warning", msg="unable to describe log streams for log group, skipping to avoid incorrect filtering",
         arn=f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:/buldoz/buldoz-bootstrap-deploy"),
    line(component="libnuke", msg="Scan complete: 4 total, 2 nukeable, 2 filtered.\n", total=4, nukeable=2,
         filtered=2),
    line(component="libnuke", msg="The above resources would be deleted with the supplied configuration."),
])
RUN = "\n".join([
    item_line("SQSQueue", QUEUE, "new", "would remove", QueueURL=QUEUE),
    item_line("IAMRole", "bdzt-r1", "new", "would remove", Name="bdzt-r1", Path="/buldoz-test/"),
    item_line("SQSQueue", QUEUE, "pending", "triggered remove", QueueURL=QUEUE),
    item_line("IAMRole", "bdzt-r1", "failed", "failed", Name="bdzt-r1", Path="/buldoz-test/"),
    line(msg="Removal requested: 1 waiting, 1 failed, 0 skipped, 0 finished\n\n", waiting=1, failed=1),
    item_line("SQSQueue", QUEUE, "finished", "removed", QueueURL=QUEUE),
    line(level="error", msg="There are resources in failed state, but none are ready for deletion, anymore."),
    item_line("IAMRole", "bdzt-r1", "failed", "failed", Name="bdzt-r1", Path="/buldoz-test/"),
    line(level="error", msg="DeleteConflict: Cannot delete entity, must detach all policies first.\n\tstatus code: 409"),
    "not json at all",
    line(level="fatal", msg="failed"),
])


def test_parse_reads_the_last_state_of_every_object():
    listing = janitor.parse(DRY_RUN)
    assert listing["scan"] == {"total": 4, "nukeable": 2, "filtered": 2}
    assert janitor._by_type(listing["items"], janitor.REMOVE) == {"IAMRole": ["bdzt-r1"], "SQSQueue": [QUEUE]}
    assert [i["props"] for i in listing["items"] if i["name"] == "bdzt-r1"] == [
        {"Name": "bdzt-r1", "Path": "/buldoz-test/"}]
    assert len(listing["errors"]) == 1 and "buldoz-bootstrap-deploy" in listing["errors"][0]
    assert "arn=arn:aws:logs" in listing["warnings"][0]

    run = janitor.parse(RUN)
    assert janitor._by_type(run["items"], janitor.DONE) == {"SQSQueue": [QUEUE]}
    [failed] = [i for i in run["items"] if i["state"] == "failed"]
    assert failed["reason"].startswith("DeleteConflict: Cannot delete entity")  # the line after it, one line
    assert run["errors"] == ["There are resources in failed state, but none are ready for deletion, anymore.",
                             "failed"]
    assert run["warnings"] == ["not json at all"]


# ---- the run, with a fake aws-nuke


class FakeNuke:
    """Answers the dry run and the real run with canned output; counts the runs."""

    def __init__(self, dry: str = DRY_RUN, real: str = RUN, dry_code: int | None = 0, real_code: int | None = 1,
                 clock: list[float] | None = None, takes: float = 0.0):
        self.outputs = {False: (dry_code, dry), True: (real_code, real)}
        self.commands: list[list[str]] = []
        self.timeouts: list[float] = []
        self.clock, self.takes = clock, takes

    def __call__(self, command: list[str], timeout: float) -> tuple[int | None, str]:
        self.commands.append(command)
        self.timeouts.append(timeout)
        if self.clock is not None:
            self.clock[0] += self.takes
        return self.outputs["--no-dry-run" in command]


def run_janitor(tmp_path: Path, fake: FakeNuke, **kwargs: Any) -> dict[str, Any]:
    return janitor.janitor(account=ACCOUNT, region=REGION, work=tmp_path / "work", nuke=lambda w: Path("/bin/nuke"),
                           run=fake, **kwargs)


def test_a_dry_run_then_the_real_run(tmp_path):
    fake = FakeNuke()
    report = run_janitor(tmp_path, fake, budget=900)
    dry, real = fake.commands
    assert dry[:2] == ["/bin/nuke", "run"] and "--no-dry-run" not in dry
    assert {"--no-alias-check", "--no-prompt", "--log-format"} <= set(dry)
    assert real[real.index("--max-wait-retries") + 1] == str(janitor.MAX_WAIT_RETRIES) and "--no-dry-run" in real
    config = json.loads((tmp_path / "work" / "nuke-config.json").read_text())
    assert config == janitor.nuke_config(ACCOUNT, REGION)
    assert report["listing"]["would_remove"] == {"IAMRole": ["bdzt-r1"], "SQSQueue": [QUEUE]}
    assert report["removed"] == {"SQSQueue": [QUEUE]}
    assert report["failed"] == [{"type": "IAMRole", "name": "bdzt-r1",
                                 "reason": "DeleteConflict: Cannot delete entity, must detach all policies first. "
                                           "status code: 409"}]
    # the ceiling's denial on the bootstrap is a warning, not a red night
    assert not any("buldoz-bootstrap" in e for e in report["errors"])
    assert any("buldoz-bootstrap-deploy" in w for w in report["warnings"])
    assert janitor.failed(report)


def test_a_queue_just_deleted_is_no_failure(tmp_path, capsys):
    """Night of 12-17: 35 "unable to list queue tags … NonExistentQueue" lines, the
    queues aws-nuke had just deleted (ListQueues lists them for up to a minute):
    warnings, logged once with their count; another error line stays red."""
    gone = line(level="error", msg="unable to list queue tags",
                error="AWS.SimpleQueueService.NonExistentQueue: The specified queue does not exist.")
    clean = "\n".join(line for line in RUN.splitlines() if "failed" not in line and "error" not in line
                      and "not json" not in line) + "\n" + item_line("IAMRole", "bdzt-r1", "finished", "removed")
    report = run_janitor(tmp_path, FakeNuke(real="\n".join([clean, gone, gone, gone]), real_code=0), budget=900)
    assert report["errors"] == [] and not janitor.failed(report)
    assert sum("NonExistentQueue" in w for w in report["warnings"]) == 3
    log = capsys.readouterr().err
    assert log.count("NonExistentQueue") == 1 and "(x3) - a queue just deleted" in log
    assert janitor.benign("AccessDenied: iam:ListRolePolicies on role bdzt-r1") is None


def test_a_clean_run_is_green(tmp_path):
    clean = "\n".join(line for line in RUN.splitlines() if "failed" not in line and "error" not in line
                      and "not json" not in line) + "\n" + item_line("IAMRole", "bdzt-r1", "finished", "removed")
    report = run_janitor(tmp_path, FakeNuke(real=clean, real_code=0), budget=900)
    assert report["removed"] == {"IAMRole": ["bdzt-r1"], "SQSQueue": [QUEUE]}
    assert report["errors"] == [] and report["failed"] == [] and not janitor.failed(report)


def test_the_real_run_removes_only_what_the_guard_passed(tmp_path):
    """Code review of 12-17: aws-nuke lists again before deleting, after the
    guard checked the dry run. The real run's config keeps everything but the
    dry run's would-remove list, by name."""
    fake = FakeNuke()
    run_janitor(tmp_path, fake, budget=900)
    real = fake.commands[1]
    config = json.loads(Path(real[real.index("--config") + 1]).read_text())
    assert config == janitor.nuke_config(ACCOUNT, REGION, approved={"IAMRole": ["bdzt-r1"], "SQSQueue": [QUEUE]})
    filters = config["accounts"][ACCOUNT]["filters"]
    assert not kept(filters, obj("SQSQueue", QUEUE, QueueURL=QUEUE))
    assert not kept(filters, obj("IAMRole", "bdzt-r1", Name="bdzt-r1", Path="/buldoz-test/"))
    later = QUEUE.replace("bdzt-q1", "bdzt-q1x")  # a prefix of an approved name is no match either
    assert kept(filters, obj("SQSQueue", later, QueueURL=later))
    assert kept(filters, obj("SQSQueue", QUEUE.replace(".", "x"), QueueURL=QUEUE.replace(".", "x")))  # "." is literal
    assert kept(filters, obj("EC2VPC", "vpc-new", ID="vpc-new", IsDefault="false"))  # a type with nothing approved


def test_kms_keys_are_listed_one_night_a_week():
    """aws-nuke's KMSKey lister reads every key of the account (4 calls each), the
    ~600 pending deletion included, to remove none since 12-17: KMSKey is in the
    config on WEEKLY_DAY (UTC) only, or with --all-types; every other type, every night."""
    assert set(janitor.WEEKLY) == {"KMSKey"} <= set(janitor.TYPES)
    week = [dt.date(2026, 12, 21) + dt.timedelta(days=i) for i in range(7)]  # Monday → Sunday
    nights = {day.weekday(): janitor.types_for(day) for day in week}
    assert nights[janitor.WEEKLY_DAY] == janitor.TYPES == janitor.types_for(week[0], all_types=True)
    for weekday, types in nights.items():
        if weekday != janitor.WEEKLY_DAY:
            assert types == [t for t in janitor.TYPES if t != "KMSKey"]
    # aliases stay nightly: one paged ListAliases, a tag read per alias (not per key)
    assert "KMSAlias" in nights[0]


def test_a_night_without_the_weekly_types_leaves_them_out_of_both_runs(tmp_path):
    types = janitor.types_for(dt.date(2026, 12, 21))  # a Monday
    fake = FakeNuke()
    report = run_janitor(tmp_path, fake, budget=900, types=types)
    configs = [json.loads(Path(c[c.index("--config") + 1]).read_text()) for c in fake.commands]
    # the dry run and the real run (its config: only_filters over the night's types)
    assert len(configs) == 2 and all(c["resource-types"] == {"includes": types} for c in configs)
    assert configs[1] == janitor.nuke_config(ACCOUNT, REGION, approved={"IAMRole": ["bdzt-r1"], "SQSQueue": [QUEUE]},
                                             types=types)
    assert report["weekly_skipped"] == ["KMSKey"]
    assert run_janitor(tmp_path, FakeNuke(), budget=900)["weekly_skipped"] == []  # every type (default)


def test_main_takes_the_types_of_the_night(tmp_path, monkeypatch):
    class Day(dt.datetime):
        @classmethod
        def now(cls, tz=None):
            return dt.datetime(2026, 12, 21, 2, 0, tzinfo=tz)  # a Monday

    monkeypatch.setattr(janitor.dt, "datetime", Day)
    monkeypatch.setattr(janitor, "_run", FakeNuke(dry=line(msg="No resource to delete.")))
    monkeypatch.delenv("CODEBUILD_BUILD_ID", raising=False)
    args = ["--account", ACCOUNT, "--region", REGION, "--nuke", "/bin/nuke", "--budget-seconds", "900"]
    for extra, weekly in (([], False), (["--all-types"], True)):
        work, out = tmp_path / f"w{len(extra)}", tmp_path / f"j{len(extra)}.json"
        assert janitor.main([*args, "--work", str(work), "--out", str(out), *extra]) == 0
        config = json.loads((work / "nuke-config.json").read_text())
        assert ("KMSKey" in config["resource-types"]["includes"]) is weekly
        assert json.loads(out.read_text())["weekly_skipped"] == ([] if weekly else ["KMSKey"])


def test_a_build_started_since_the_dry_run_keeps_its_objects(tmp_path):
    item = item_line("SQSQueue", QUEUE, "new", "would remove", QueueURL=QUEUE,
                     **{"tag:buldoz:managed-by": "buldoznightlylater22222222"})
    fake = FakeNuke(dry=item)
    report = run_janitor(tmp_path, fake, budget=900, still_running=lambda: {"buldoznightlylater22222222"})
    assert len(fake.commands) == 1 and janitor.failed(report)  # no real run: refused, red
    assert any("a run still going" in e for e in report["errors"])
    fake = FakeNuke()
    report = run_janitor(tmp_path, fake, budget=900, still_running=lambda: {"buldoznightlyother2222222"})
    assert len(fake.commands) == 2 and report["running"] == ["buldoznightlyother2222222"]


def test_nothing_to_remove_means_no_real_run(tmp_path):
    fake = FakeNuke(dry=line(msg="No resource to delete.", component="libnuke"))
    report = run_janitor(tmp_path, fake, budget=900)
    assert len(fake.commands) == 1 and report["removed"] == {} and not janitor.failed(report)


def test_dry_run_only_deletes_nothing(tmp_path):
    fake = FakeNuke()
    report = run_janitor(tmp_path, fake, budget=900, dry_run_only=True)
    assert len(fake.commands) == 1 and report["listing"]["would_remove"]


def test_the_guard_refuses_a_run_that_would_remove_a_protected_object(tmp_path):
    """aws-nuke's filters failed (a renamed property, a parser change): the
    dry run's list is checked again, without them."""
    dry = DRY_RUN + "\n" + item_line("S3Bucket", f"s3://buldoz-bootstrap-state-{ACCOUNT}", "new", "would remove",
                                     Name=f"buldoz-bootstrap-state-{ACCOUNT}")
    dry += "\n" + item_line("EC2VPC", "vpc-1", "new", "would remove", IsDefault="true")
    fake = FakeNuke(dry=dry)
    report = run_janitor(tmp_path, fake, budget=900)
    assert len(fake.commands) == 1, "no real run"
    assert janitor.failed(report)
    assert any("buldoz-bootstrap-state" in e and "names 'buldoz-bootstrap'" in e for e in report["errors"])
    assert any("vpc-1: part of the default VPC" in e for e in report["errors"])


def test_the_guard_refuses_too_many_removals(tmp_path):
    many = "\n".join(item_line("SQSQueue", f"{QUEUE}{i}", "new", "would remove", QueueURL=f"{QUEUE}{i}")
                     for i in range(janitor.MAX_REMOVALS + 1))
    fake = FakeNuke(dry=many)
    report = run_janitor(tmp_path, fake, budget=900)
    assert len(fake.commands) == 1 and any("more than 300" in e for e in report["errors"])


def test_the_budget_skips_cuts_and_is_never_red(tmp_path):
    fake = FakeNuke()
    report = run_janitor(tmp_path, fake, budget=30)
    assert fake.commands == [] and report["skipped"] == "time budget spent (30 s left)"
    assert not janitor.failed(report)

    now = [0.0]
    fake = FakeNuke(real_code=None, clock=now, takes=100.0)  # each run takes 100 s; the real one is cut
    report = run_janitor(tmp_path, fake, budget=400, clock=lambda: now[0])
    assert fake.timeouts == [400.0, 300.0]  # what is left of the budget, each time
    assert report["budget_spent"] and report["removed"] == {"SQSQueue": [QUEUE]}

    now = [0.0]
    fake = FakeNuke(clock=now, takes=350.0)  # the dry run left too little for the real one
    report = run_janitor(tmp_path, fake, budget=400, clock=lambda: now[0])
    assert len(fake.commands) == 1 and report["budget_spent"]
    assert report["unfinished"] == {"IAMRole": ["bdzt-r1"], "SQSQueue": [QUEUE]}


def test_a_failure_before_aws_nuke_runs_is_reported(tmp_path):
    def broken(work):
        raise janitor.JanitorError("SHA-256 mismatch")

    report = janitor.janitor(account=ACCOUNT, region=REGION, work=tmp_path, nuke=broken, run=FakeNuke(), budget=900)
    assert report["errors"] == ["JanitorError: SHA-256 mismatch"]


def test_main_writes_the_report_and_fails_on_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(janitor, "_run", FakeNuke())
    out = tmp_path / "janitor.json"
    code = janitor.main(["--account", ACCOUNT, "--region", REGION, "--nuke", "/bin/nuke", "--work",
                         str(tmp_path / "w"), "--budget-seconds", "900", "--out", str(out)])
    assert code == 1 and json.loads(out.read_text())["failed"][0]["name"] == "bdzt-r1"


def test_the_objects_of_a_run_still_going_are_kept(tmp_path, monkeypatch):
    """Runs overlap (one store id per run, sweep.store_id_for): the janitor of one
    keeps the objects of the other while its build is IN_PROGRESS, by filter
    and by guard; its own run's objects and finished runs' still go."""
    other, own = sweep.store_id_for("p:other"), sweep.store_id_for("p:own")
    queue = obj("SQSQueue", "q", QueueURL="https://sqs/bdzt-q", **{"tag:buldoz:managed-by": other})
    attachment = obj("IAMRolePolicyAttachment", "bdzt-r -> P", RoleName="bdzt-r", RolePath=policies.ROLE_PATH,
                     **{"tag:role:buldoz:managed-by": other})
    mine = obj("SQSQueue", "m", QueueURL="https://sqs/bdzt-m", **{"tag:buldoz:managed-by": own})
    filters = janitor.nuke_config(ACCOUNT, REGION, running=[other])["accounts"][ACCOUNT]["filters"]
    assert kept(filters, queue) and kept(filters, attachment) and not kept(filters, mine)
    assert "still going" in janitor.guard({**queue, "state": "new"}, [other])
    assert janitor.guard({**mine, "state": "new"}, [other]) is None

    class CodeBuild:
        def list_builds_for_project(self, **kwargs):
            return {"ids": ["p:other", "p:own", "p:done"]}

        def batch_get_builds(self, ids):
            return {"builds": [{"id": "p:other", "buildStatus": "IN_PROGRESS"},
                               {"id": "p:own", "buildStatus": "IN_PROGRESS"},
                               {"id": "p:done", "buildStatus": "SUCCEEDED"}]}

    monkeypatch.setattr(janitor.sweep, "codebuild_client", lambda region: CodeBuild())
    monkeypatch.setattr(janitor, "_run", FakeNuke(dry=line(msg="No resource to delete.")))
    monkeypatch.setenv("CODEBUILD_BUILD_ID", "p:own")
    monkeypatch.setenv("BULDOZ_TEST_STORE_ID", own)
    out = tmp_path / "janitor.json"
    assert janitor.main(["--account", ACCOUNT, "--region", REGION, "--nuke", "/bin/nuke", "--work",
                         str(tmp_path / "w"), "--budget-seconds", "900", "--out", str(out)]) == 0
    assert json.loads(out.read_text())["running"] == [other]
    config = json.loads((tmp_path / "w" / "nuke-config.json").read_text())
    assert janitor.running_filters([other])[0] in config["accounts"][ACCOUNT]["filters"]["__global__"]


# ---- the pinned binary


def tarball(content: bytes = b"#!/bin/sh\necho nuke\n", name: str = "aws-nuke") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for member, data in ((name, content), ("README.md", b"readme")):
            info = tarfile.TarInfo(member)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def pin(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "aws-nuke.toml"
    digest = hashlib.sha256(data).hexdigest()
    path.write_text(f'version = "v9.9.9"\n[sha256]\namd64 = "{digest}"\narm64 = "{"0" * 64}"\n')
    return path


def test_fetch_verifies_the_checksum_and_extracts_the_binary_only(tmp_path):
    data = tarball()
    urls = []

    def opener(url):
        urls.append(url)
        return io.BytesIO(data)

    binary = janitor.fetch(tmp_path / "bin", pin=pin(tmp_path, data), machine="x86_64", opener=opener)
    assert urls == ["https://github.com/ekristen/aws-nuke/releases/download/v9.9.9/aws-nuke-v9.9.9-linux-amd64.tar.gz"]
    assert binary.read_bytes() == b"#!/bin/sh\necho nuke\n" and os.access(binary, os.X_OK)
    assert sorted(p.name for p in (tmp_path / "bin").iterdir()) == ["aws-nuke"]

    with pytest.raises(janitor.JanitorError, match="SHA-256 .* pinned 0{64}: refused"):
        janitor.fetch(tmp_path / "arm", pin=pin(tmp_path, data), machine="aarch64", opener=lambda url: io.BytesIO(data))
    assert not (tmp_path / "arm" / "aws-nuke").exists()

    other = tarball(name="something-else")
    with pytest.raises(janitor.JanitorError, match="no aws-nuke file"):
        janitor.fetch(tmp_path / "x", pin=pin(tmp_path, other), machine="amd64", opener=lambda url: io.BytesIO(other))
    with pytest.raises(janitor.JanitorError, match="no pinned aws-nuke for machine 'riscv64'"):
        janitor.arch("riscv64")


def test_the_pin_names_a_release_and_both_architectures():
    spec = janitor.pinned()
    assert re.fullmatch(r"v\d+\.\d+\.\d+", spec["version"])
    assert set(spec["sha256"]) == {"amd64", "arm64"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", s) for s in spec["sha256"].values())
    # the build machines (main.py BUILD, bootstrap.cfn.yaml BuildArch): x86_64 and aarch64
    assert {janitor.arch("x86_64"), janitor.arch("aarch64")} == set(spec["sha256"])


# ---- on Floci: the real aws-nuke, a dry run (nothing is deleted)

FLOCI = os.environ.get("BULDOZ_TEST_FLOCI_ENDPOINT", "")
NUKE = os.environ.get("BULDOZ_TEST_AWS_NUKE", "")


@pytest.mark.skipif(not (FLOCI and NUKE), reason="BULDOZ_TEST_FLOCI_ENDPOINT and BULDOZ_TEST_AWS_NUKE (an aws-nuke "
                                                 "binary of the pinned version) not both set")
def test_a_dry_run_on_floci_keeps_the_protected_and_lists_the_rest(tmp_path, monkeypatch):
    import botocore.session

    account = str(secrets.randbelow(9 * 10**11) + 10**11)  # Floci: a 12-digit access key is its own account
    for key in [k for k in os.environ if k.startswith("AWS_")]:
        monkeypatch.delenv(key)
    for key, value in dict(AWS_ACCESS_KEY_ID=account, AWS_SECRET_ACCESS_KEY="test", AWS_DEFAULT_REGION=REGION,
                           AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull,
                           AWS_EC2_METADATA_DISABLED="true").items():
        monkeypatch.setenv(key, value)
    session = botocore.session.Session()

    def client(name):
        return session.create_client(name, region_name=REGION, endpoint_url=FLOCI)

    iam, sqs, s3, logs, sm, cb, sch, bud, ec2, kms = (client(n) for n in (
        "iam", "sqs", "s3", "logs", "secretsmanager", "codebuild", "scheduler", "budgets", "ec2", "kms"))
    trust = json.dumps({"Version": "2012-10-17", "Statement": []})
    doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:ListBucket",
                                                              "Resource": "*"}]})
    bucket = {"CreateBucketConfiguration": {"LocationConstraint": REGION}}
    # protected: the bootstrap, test-infra, the account's own
    for name, path in (("buldoz-bootstrap-deploy", "/"), ("AccountFullAccessRole", "/managed/"),
                       ("OrganizationAccountAccessRole", "/"), (f"{policies.INFRA}-runner", policies.ROLE_PATH)):
        iam.create_role(RoleName=name, Path=path, AssumeRolePolicyDocument=trust)
    iam.create_policy(PolicyName="buldoz-bootstrap-ceiling", PolicyDocument=doc)
    runner_policy = iam.create_policy(PolicyName=f"{policies.INFRA}-runner", Path=policies.ROLE_PATH,
                                      PolicyDocument=doc)["Policy"]["Arn"]
    iam.attach_role_policy(RoleName=f"{policies.INFRA}-runner", PolicyArn=runner_policy)
    s3.create_bucket(Bucket=f"buldoz-bootstrap-state-{account}", **bucket)
    logs.create_log_group(logGroupName="/buldoz/buldoz-bootstrap-deploy")
    logs.create_log_group(logGroupName=f"/buldoz/{policies.INFRA}")
    sm.create_secret(Name="buldoz-bootstrap/github-app")
    project = dict(source={"type": "NO_SOURCE", "buildspec": "version: 0.2"}, artifacts={"type": "NO_ARTIFACTS"},
                   environment={"type": "LINUX_CONTAINER", "image": "x", "computeType": "BUILD_GENERAL1_SMALL"},
                   serviceRole=f"arn:aws:iam::{account}:role/r")
    cb.create_project(name=policies.NIGHTLY_PROJECT, **project)
    target = {"Arn": f"arn:aws:sqs:{REGION}:{account}:x", "RoleArn": f"arn:aws:iam::{account}:role/r"}
    sch.create_schedule(Name=f"{policies.INFRA}-deploy", ScheduleExpression="rate(1 day)",
                        FlexibleTimeWindow={"Mode": "OFF"}, Target=target)
    bud.create_budget(AccountId=account, Budget={"BudgetName": "buldoz-bootstrap-cost", "TimeUnit": "MONTHLY",
                                                 "BudgetType": "COST",
                                                 "BudgetLimit": {"Amount": "20", "Unit": "USD"}})
    sqs.create_queue(QueueName="bdzt-tagged-test-infra", tags={"buldoz:stack": "test-infra"})  # kept by its tag
    sqs.create_queue(QueueName="someone-else")  # out of the runner's scope
    # left by the tests
    iam.create_role(RoleName="worker-bdzt1", Path=policies.ROLE_PATH, AssumeRolePolicyDocument=trust)
    test_policy = iam.create_policy(PolicyName="bdzt-p1", Path=policies.ROLE_PATH, PolicyDocument=doc)
    iam.attach_role_policy(RoleName="worker-bdzt1", PolicyArn=test_policy["Policy"]["Arn"])
    iam.put_role_policy(RoleName="worker-bdzt1", PolicyName="inline", PolicyDocument=doc)
    sqs.create_queue(QueueName="bdzt-q1")
    s3.create_bucket(Bucket=f"bdzt-b-{account}", **bucket)
    logs.create_log_group(logGroupName="/bdzt/lg1")
    sm.create_secret(Name="bdzt-s1")
    cb.create_project(name="bdzt-cb1", **project)
    sch.create_schedule(Name="bdzt-sch1", ScheduleExpression="rate(1 day)", FlexibleTimeWindow={"Mode": "OFF"},
                        Target=target)
    bud.create_budget(AccountId=account, Budget={"BudgetName": "bdzt-bud1", "TimeUnit": "MONTHLY",
                                                 "BudgetType": "COST", "BudgetLimit": {"Amount": "1", "Unit": "USD"}})
    vpc = ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.9.1.0/24")["Subnet"]["SubnetId"]
    group = ec2.create_security_group(GroupName="bdzt-sg", Description="x", VpcId=vpc)["GroupId"]
    key = kms.create_key(Description="bdzt-k1")["KeyMetadata"]["KeyId"]

    report = janitor.janitor(account=account, region=REGION, work=tmp_path, nuke=lambda w: Path(NUKE),
                             endpoint=FLOCI, dry_run_only=True, budget=600)
    assert report["errors"] == [], report
    would = report["listing"]["would_remove"]
    assert [u.rsplit("/", 1)[1] for u in would.pop("SQSQueue")] == ["bdzt-q1"]
    assert would == {
        "BudgetsBudget": ["bdzt-bud1"], "CloudWatchLogsLogGroup": ["/bdzt/lg1"], "CodeBuildProject": ["bdzt-cb1"],
        "EC2SecurityGroup": [group], "EC2Subnet": [subnet], "EC2VPC": [vpc],
        "IAMPolicy": [test_policy["Policy"]["Arn"]], "IAMRole": ["worker-bdzt1"],
        "IAMRolePolicy": ["worker-bdzt1 -> inline"], "IAMRolePolicyAttachment": ["worker-bdzt1 -> bdzt-p1"],
        "KMSKey": [key], "S3Bucket": [f"s3://bdzt-b-{account}"], "SchedulerSchedule": ["bdzt-sch1"],
        "SecretsManagerSecret": [would["SecretsManagerSecret"][0]],
    }, would
    assert ":secret:bdzt-s1-" in would["SecretsManagerSecret"][0]
    assert report["listing"]["scan"]["filtered"] >= 14  # the protected ones, the default VPC, AWS's keys

    # the real run, with only what the guard passed: a queue made after the dry run stays
    def run(command, timeout):
        if "--no-dry-run" in command:  # between the dry run (and the guard) and the real run
            sqs.create_queue(QueueName="bdzt-q1-later")
        return janitor._run(command, timeout)

    real = janitor.janitor(account=account, region=REGION, work=tmp_path / "real", nuke=lambda w: Path(NUKE),
                           endpoint=FLOCI, budget=600, run=run)
    approved = real["listing"]["would_remove"]
    removed_or_failed = {t: sorted(set(real["removed"].get(t, []))
                                   | {f["name"] for f in real["failed"] if f["type"] == t})
                         for t in approved}
    assert removed_or_failed == approved, real
    assert sqs.get_queue_url(QueueName="bdzt-q1-later")["QueueUrl"].endswith("/bdzt-q1-later")

"""The runner's IAM document (aws/policies.py): shape and limits.
IAM itself is not emulated by Floci; the first real nights check the rest."""

import json

import policies

ACCOUNT, REGION = "123456789012", "eu-west-1"
CEILING = f"arn:aws:iam::{ACCOUNT}:policy/buldoz-bootstrap-ceiling"
SECRET = f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:buldoz-bootstrap/github-app-AbC123"


def docs():
    """The runner's managed policies (one holds 6144 characters at most)."""
    return [policies.runner_policy(account=ACCOUNT, region=REGION, secret_arn=SECRET,
                                   log_group="/buldoz/buldoz-nightly", ceiling_arn=CEILING),
            policies.runner_infra_policy(account=ACCOUNT, region=REGION),
            policies.runner_net_policy(account=ACCOUNT, region=REGION),
            policies.runner_svc_policy(account=ACCOUNT, region=REGION),
            policies.runner_edge_policy(account=ACCOUNT, region=REGION),
            policies.runner_native_policy(account=ACCOUNT, region=REGION, ceiling_arn=CEILING)]


def doc():
    """Both documents as one: IAM evaluates the union of a role's policies."""
    return {"Version": "2012-10-17", "Statement": [s for d in docs() for s in d["Statement"]]}


def statements(effect):
    return [s for s in doc()["Statement"] if s["Effect"] == effect]


def actions(statement):
    a = statement.get("Action", [])  # a NotAction statement names no action
    return [a] if isinstance(a, str) else a


def resources(statement):
    r = statement.get("Resource", [])
    return [r] if isinstance(r, str) else r


def test_documents_are_valid_json_under_the_size_limit():
    for document in docs():
        text = json.dumps(document, separators=(",", ":"))
        assert len(text) < 6144  # managed policy limit (characters, whitespace excluded)
    assert len({s["Sid"] for s in doc()["Statement"]}) == len(doc()["Statement"])


IAM_WRITE = ("iam:Create", "iam:Delete", "iam:Put", "iam:Attach", "iam:Detach", "iam:Update", "iam:Tag",
             "iam:Untag", "iam:Set", "iam:PassRole")


def test_no_allow_grants_escalation_and_iam_writes_stay_under_the_test_path():
    allowed = {a for s in statements("Allow") for a in actions(s)}
    assert not allowed & set(policies.ESCALATION)
    assert not any(a in ("*", "iam:*") or a.endswith(":*") and a.startswith(("iam:", "sts:")) for a in allowed)
    for s in statements("Allow"):
        if any(a.startswith(IAM_WRITE) for a in actions(s)):
            # roles, policies and instance profiles under the test path; users and groups
            # there with the prefix (G1); OIDC providers have no path, so theirs is the name
            # prefix (policies.py OidcProvidersUnderTest)
            assert all(r.startswith((f"arn:aws:iam::{ACCOUNT}:role/buldoz-test/",
                                     f"arn:aws:iam::{ACCOUNT}:policy/buldoz-test/",
                                     f"arn:aws:iam::{ACCOUNT}:instance-profile/buldoz-test/"))
                       or r.startswith((f"arn:aws:iam::{ACCOUNT}:user/buldoz-test/",
                                        f"arn:aws:iam::{ACCOUNT}:group/buldoz-test/",
                                        f"arn:aws:iam::{ACCOUNT}:oidc-provider/")) and policies.PREFIX in r
                       for r in resources(s)), s["Sid"]
    denied = {a for s in statements("Deny") for a in actions(s)}
    assert set(policies.ESCALATION) <= denied
    assert {"iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
            "iam:DeleteUserPermissionsBoundary", "iam:CreateLoginProfile", "sts:AssumeRole"} <= set(policies.ESCALATION)
    # users, keys and group permissions: allowed under the test path only (G1)
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    elsewhere = by_sid["NoUserWritesElsewhere"]
    assert {"iam:CreateUser", "iam:CreateAccessKey", "iam:AddUserToGroup"} <= set(elsewhere["Action"]) \
        == set(policies.USER_WRITES)
    assert elsewhere["NotResource"] == [f"arn:aws:iam::{ACCOUNT}:user/buldoz-test/*",
                                        f"arn:aws:iam::{ACCOUNT}:group/buldoz-test/*"]


def test_test_roles_get_permissions_from_test_policies_only():
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    elsewhere = by_sid["NoIamWritesElsewhere"]
    assert set(elsewhere["Action"]) == set(policies.TEST_PATH_ONLY)
    assert elsewhere["NotResource"] == [f"arn:aws:iam::{ACCOUNT}:role/buldoz-test/*",
                                        f"arn:aws:iam::{ACCOUNT}:policy/buldoz-test/*"]
    assert by_sid["AttachTestPoliciesOnly"]["Condition"] == {
        "ArnNotLike": {"iam:PolicyARN": f"arn:aws:iam::{ACCOUNT}:policy/buldoz-test/*"}}
    assert by_sid["AttachNoInfrastructurePolicy"]["Condition"] == {
        "ArnLike": {"iam:PolicyARN": f"arn:aws:iam::{ACCOUNT}:policy/buldoz-test/buldoz-nightly-*"}}
    assert by_sid["TestIamPassRole"]["Condition"] == {"StringEquals": {"iam:PassedToService": policies.PASSED_TO}}
    assert set(policies.PASSED_TO) == {  # the services Phase A's types hand a test role to
        "codebuild.amazonaws.com", "scheduler.amazonaws.com", "lambda.amazonaws.com",
        "ec2.amazonaws.com", "ecs-tasks.amazonaws.com", "eks.amazonaws.com", "events.amazonaws.com"}


def test_lambda_only_on_prefixed_functions_and_never_shared_with_an_account():
    """Functions by name; mappings (a UUID, no name) by the function they feed;
    a permission names a service principal, never an account (it would share the
    function, as a bucket or key policy would)."""
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    functions = f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:*bdzt*"
    assert by_sid["FunctionsUnderTest"]["Resource"] == functions
    assert "lambda:AddPermission" not in by_sid["FunctionsUnderTest"]["Action"]
    add = by_sid["FunctionPermissionsForServices"]
    assert (add["Action"], add["Resource"]) == ("lambda:AddPermission", functions)
    assert add["Condition"] == {"StringLike": {"lambda:Principal": "*.amazonaws.com"}}
    mappings = by_sid["MappingsUnderTest"]
    assert mappings["Condition"] == {"ArnLike": {"lambda:FunctionArn": functions}}
    assert all(a.endswith("EventSourceMapping") for a in mappings["Action"])
    assert by_sid["MappingTags"]["Resource"] == f"arn:aws:lambda:{REGION}:{ACCOUNT}:event-source-mapping:*"
    assert all(a.split(":")[1].startswith(("Get", "List")) for a in by_sid["LambdaRead"]["Action"])


def test_the_sweep_reads_the_nightly_projects_builds_only():
    """sweep.py: which runs are still going (their stores are not swept)."""
    own = {s["Sid"]: s for s in doc()["Statement"]}["OwnBuilds"]
    assert own["Action"] == ["codebuild:ListBuildsForProject", "codebuild:BatchGetBuilds"]
    assert own["Resource"] == f"arn:aws:codebuild:{REGION}:{ACCOUNT}:project/buldoz-nightly-aws"


def test_infra_types_only_on_prefixed_names_and_never_a_secret_value():
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    for sid in ("LogGroupsUnderTest", "SecretsUnderTest", "ProjectsUnderTest", "SchedulesUnderTest",
                "BudgetsUnderTest", "TopicsUnderTest"):
        assert resources(by_sid[sid])[0].endswith("*bdzt*"), sid
    allowed = {a for s in statements("Allow") for a in actions(s)}
    assert "secretsmanager:PutSecretValue" not in allowed
    assert {s["Resource"] for s in statements("Allow") if "secretsmanager:GetSecretValue" in actions(s)} == {SECRET}


def test_roles_only_under_the_test_path_and_names_under_the_prefix():
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    assert by_sid["RolesUnderTest"]["Resource"] == f"arn:aws:iam::{ACCOUNT}:role/buldoz-test/*"
    assert by_sid["QueuesUnderTest"]["Resource"] == f"arn:aws:sqs:{REGION}:{ACCOUNT}:*bdzt*"
    assert all("bdzt" in r for r in by_sid["BucketsUnderTest"]["Resource"])
    for sid in ("Ec2UnderTest", "CloudControl"):
        assert by_sid[sid]["Condition"] == {"StringEquals": {"aws:RequestedRegion": REGION}}


def test_every_wildcard_resource_allow_is_read_only_or_region_bound():
    """One exception, pinned here so nothing joins it quietly: GlobalCreates, the creates
    of the two global services (exempt from the ceiling's ThisRegionOnly) that take no
    resource ARN; what they make is reachable only through account-scoped statements."""
    for s in statements("Allow"):
        if s["Resource"] == "*" and "Condition" not in s and s["Sid"] != "GlobalCreates":
            assert all(a.split(":")[1].startswith(("Get", "List", "Describe", "View", "BatchGet"))
                       for a in actions(s)), s["Sid"]
    creates = {s["Sid"]: s for s in statements("Allow")}["GlobalCreates"]
    assert set(creates["Action"]) == set(policies.GLOBAL_CREATES)
    assert all(a.split(":")[0] in ("route53", "cloudfront") and a.split(":")[1].startswith("Create")
               for a in policies.GLOBAL_CREATES)


def test_trust_is_bound_to_the_account():
    t = policies.trust("codebuild.amazonaws.com", ACCOUNT)["Statement"][0]
    assert t["Principal"] == {"Service": "codebuild.amazonaws.com"}
    assert t["Condition"] == {"StringEquals": {"aws:SourceAccount": ACCOUNT}}


def test_the_runner_cannot_touch_its_own_role_and_policy():
    """The runner lives under /buldoz-test/ like the roles the tests create: the
    deny names it there."""
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    hands_off = by_sid["HandsOffTheInfrastructure"]
    # everything but reads: listing roles (rebuild, the sweep) reads the runner's too
    assert "Action" not in hands_off and hands_off["NotAction"] == ["iam:Get*", "iam:List*"]
    assert hands_off["Resource"] == [f"arn:aws:iam::{ACCOUNT}:role/buldoz-test/buldoz-nightly-*",
                                     f"arn:aws:iam::{ACCOUNT}:policy/buldoz-test/buldoz-nightly-*"]
    assert by_sid["GitHubApp"]["Resource"] == SECRET


def test_listed_types_are_readable_whole():
    """A list reads every object of its type (by_owner): roles and policies
    anywhere, every bucket's configuration, topics, keys, log groups, projects,
    schedules and budgets, reads only."""
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    assert {"iam:ListRoles", "iam:GetRole", "iam:ListRoleTags", "kms:ListKeys", "sns:ListTopics",
            "sns:GetTopicAttributes"} <= set(by_sid["Read"]["Action"])
    assert {"iam:GetPolicy", "logs:ListTagsForResource", "codebuild:BatchGetProjects", "scheduler:GetSchedule",
            "budgets:ViewBudget"} <= set(by_sid["InfraRead"]["Action"])
    assert by_sid["ListedBucketsRead"]["Resource"] == "arn:aws:s3:::*"
    assert all(a.startswith(("s3:Get", "s3:List")) for a in by_sid["ListedBucketsRead"]["Action"])


def test_keys_and_topics_under_test_cannot_be_shared():
    """KMS keys are bounded by region (no name), topics by the prefix; neither
    resource policy can be opened to other accounts."""
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    assert by_sid["KeysUnderTest"]["Condition"] == {"StringEquals": {"aws:RequestedRegion": REGION}}
    assert by_sid["TopicsUnderTest"]["Resource"] == f"arn:aws:sns:{REGION}:{ACCOUNT}:*bdzt*"
    allowed = {a for s in statements("Allow") for a in actions(s)}
    assert not allowed & {"kms:PutKeyPolicy", "kms:CreateGrant", "kms:Decrypt", "kms:Encrypt", "sns:AddPermission",
                          "kms:*", "sns:*"}


def test_trust_can_name_one_source():
    t = policies.trust("codebuild.amazonaws.com", ACCOUNT, source_arn="arn:aws:codebuild:eu-west-1:1:project/p")
    assert t["Statement"][0]["Condition"] == {"StringEquals": {
        "aws:SourceAccount": ACCOUNT, "aws:SourceArn": "arn:aws:codebuild:eu-west-1:1:project/p"}}


def test_roles_the_tests_create_carry_the_ceiling():
    bounded = {s["Sid"]: s for s in doc()["Statement"]}["TestRolesBounded"]
    assert bounded["Effect"] == "Deny" and bounded["Action"] == "iam:CreateRole"
    assert bounded["Condition"] == {"StringNotEquals": {"iam:PermissionsBoundary": CEILING}}


# ---- Phase A (policies.py: runner_net_policy, runner_svc_policy, runner_edge_policy)

# every Phase A service (plan § Phase A, batches A1-A5) and a write that proves it
PHASE_A_WRITES = {
    "ec2": "ec2:CreateInternetGateway", "autoscaling": "autoscaling:CreateAutoScalingGroup",
    "elasticloadbalancing": "elasticloadbalancing:CreateLoadBalancer", "iam": "iam:CreateInstanceProfile",
    "kms": "kms:CreateAlias", "ssm": "ssm:PutParameter", "sns": "sns:Subscribe", "events": "events:PutRule",
    "cloudwatch": "cloudwatch:PutMetricAlarm", "ecr": "ecr:CreateRepository", "dynamodb": "dynamodb:CreateTable",
    "ecs": "ecs:CreateCluster", "apigateway": "apigateway:POST", "route53": "route53:CreateHostedZone",
    "acm": "acm:RequestCertificate", "cloudfront": "cloudfront:CreateDistribution",
    "cognito-idp": "cognito-idp:CreateUserPool", "rds": "rds:CreateDBInstance", "eks": "eks:CreateCluster",
}


def test_every_phase_a_service_is_present():
    allowed = {a for s in statements("Allow") for a in actions(s)}
    for service, action in PHASE_A_WRITES.items():
        assert action in allowed, service
    # and the EC2 networking, instance and NAT families in full
    for group in (policies.EC2_NETWORKING_UNDER_TEST, policies.EC2_INSTANCES_UNDER_TEST,
                  policies.NAT_GATEWAYS_UNDER_TEST):
        assert set(group) <= allowed


def test_phase_a_writes_are_scoped():
    """Every Phase A write statement is bounded: by the test prefix or path where the ARN
    carries a name, by the account's generated-id ARNs otherwise, by the region when the
    action takes no resource (REGIONAL_CREATES and all of EC2); GlobalCreates alone is
    neither, pinned by test_every_wildcard_resource_allow_is_read_only_or_region_bound."""
    reads = ("Get", "List", "Describe", "View", "BatchGet")
    account_scoped = {  # generated ids: the account (and region, when the ARN has one)
        "ZonesUnderTest", "CertificatesUnderTest", "CloudFrontUnderTest", "CognitoUnderTest", "ApisUnderTest"}
    phase_a = [s for d in docs()[2:5] for s in d["Statement"] if s["Effect"] == "Allow"]  # G1: its own test
    for s in phase_a:
        if all(a.split(":")[1].startswith(reads) for a in actions(s)) or s["Sid"] == "GlobalCreates":
            continue
        if s["Resource"] == "*":
            assert s.get("Condition", {}).get("StringEquals", {}).get("aws:RequestedRegion") == REGION, s["Sid"]
        elif s["Sid"] in account_scoped:
            # route53 and apigateway ARNs carry no account id: the ARN only reaches this
            # account's objects (and the region, where the ARN has one)
            assert all(ACCOUNT in r or r.startswith((f"arn:aws:apigateway:{REGION}::/", "arn:aws:route53:::"))
                       for r in resources(s)), s["Sid"]
        elif "Condition" not in s:
            # kms key/*: an alias's target key has no name (keys are region-bound anyway);
            # RDS pg/og:default*: CreateDBInstance also checks the default groups
            assert all("bdzt" in r or "/buldoz-test/" in r
                       or r in (f"arn:aws:kms:{REGION}:{ACCOUNT}:key/*",
                                f"arn:aws:rds:{REGION}:{ACCOUNT}:pg:default*",
                                f"arn:aws:rds:{REGION}:{ACCOUNT}:og:default*")
                       for r in resources(s)), s["Sid"]


def test_phase_a_leaves_sharing_and_values_out():
    """What NoSharing closes elsewhere stays out here: no repository or REST API resource
    policy; secret values stay unreadable, and parameter values only under the prefix."""
    allowed = {a for s in statements("Allow") for a in actions(s)}
    assert not allowed & {"ecr:SetRepositoryPolicy", "ecr:DeleteRepositoryPolicy", "apigateway:UpdateRestApiPolicy",
                          "dynamodb:PutResourcePolicy", "route53:AssociateVPCWithHostedZone",
                          "ec2:AcceptAddressTransfer", "kms:CreateGrant", "iam:CreateServiceLinkedRole"}
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    for action in ("ssm:GetParameter", "ssm:GetParameters"):
        granting = [s for s in statements("Allow") if action in actions(s)]
        assert [s["Sid"] for s in granting] == ["ParametersUnderTest"]
    assert by_sid["ParametersUnderTest"]["Resource"].endswith(f"parameter/*{policies.PREFIX}*")


def test_phase_a_name_scoping_follows_the_arns():
    """Spot checks of the ARN shapes the scoping rests on (the Service Authorization
    Reference of 12-21): ELBv2 and ECS ARNs all carry a name, an ASG's its own, aliases
    and keys both checked by kms:CreateAlias, instance profiles under the test path."""
    by_sid = {s["Sid"]: s for s in doc()["Statement"]}
    assert by_sid["ElbUnderTest"]["Resource"] == f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:*bdzt*"
    assert by_sid["EcsUnderTest"]["Resource"] == f"arn:aws:ecs:{REGION}:{ACCOUNT}:*bdzt*"
    assert by_sid["AutoScalingUnderTest"]["Resource"].endswith(":autoScalingGroupName/*bdzt*")
    assert by_sid["AliasesUnderTest"]["Resource"] == [f"arn:aws:kms:{REGION}:{ACCOUNT}:alias/*bdzt*",
                                                      f"arn:aws:kms:{REGION}:{ACCOUNT}:key/*"]
    assert by_sid["InstanceProfilesUnderTest"]["Resource"] == f"arn:aws:iam::{ACCOUNT}:instance-profile/buldoz-test/*"
    assert by_sid["OidcProvidersUnderTest"]["Resource"] == f"arn:aws:iam::{ACCOUNT}:oidc-provider/*bdzt*"
    assert by_sid["RdsUnderTest"]["Resource"][:2] == [f"arn:aws:rds:{REGION}:{ACCOUNT}:db:*bdzt*",
                                                      f"arn:aws:rds:{REGION}:{ACCOUNT}:subgrp:*bdzt*"]
    assert by_sid["RegionalCreates"]["Condition"] == {"StringEquals": {"aws:RequestedRegion": REGION}}
    assert set(by_sid["RegionalCreates"]["Action"]) == set(policies.REGIONAL_CREATES)


def test_g1_statements_are_scoped():
    """runner_native_policy (G1, buldoz-aws#39): IAM users and groups under the test path
    with the prefix, every user bounded; DocumentDB by prefixed names (the default groups
    aside); network ACLs on the region's ACLs; SES receipt rules (no resource-level
    permissions) by the region, never activating a rule set."""
    by_sid = {s["Sid"]: s for s in docs()[5]["Statement"]}
    assert by_sid["UsersUnderTest"]["Resource"] == f"arn:aws:iam::{ACCOUNT}:user/buldoz-test/*bdzt*"
    assert by_sid["GroupsUnderTest"]["Resource"] == f"arn:aws:iam::{ACCOUNT}:group/buldoz-test/*bdzt*"
    assert by_sid["TestUsersBounded"]["Condition"] == {"StringNotEquals": {"iam:PermissionsBoundary": CEILING}}
    assert by_sid["ReceiptRulesUnderTest"]["Condition"] == {"StringEquals": {"aws:RequestedRegion": REGION}}
    assert by_sid["NetworkAclsUnderTest"]["Resource"] == f"arn:aws:ec2:{REGION}:{ACCOUNT}:network-acl/*"
    assert by_sid["NetworkAclVpcs"]["Action"] == "ec2:CreateNetworkAcl"
    assert by_sid["DocDbClustersUnderTest"]["Resource"] == f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster:*bdzt*"
    assert by_sid["DocDbDefaultGroups"]["Resource"] == [f"arn:aws:rds:{REGION}:{ACCOUNT}:subgrp:default",
                                                        f"arn:aws:rds:{REGION}:{ACCOUNT}:cluster-pg:default*"]
    allowed = {a for s in statements("Allow") for a in actions(s)}
    assert not allowed & {"ses:SetActiveReceiptRuleSet", "iam:DeleteUserPermissionsBoundary",
                          "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:CreateServiceLinkedRole"}
    assert all(a.split(":")[1].startswith(("Get", "List", "Describe")) for a in by_sid["NativeRead"]["Action"])
    # a test user, group or role gets the tests' own managed policies only
    attach = {s["Sid"]: s for s in doc()["Statement"]}["AttachTestPoliciesOnly"]
    assert {"iam:AttachUserPolicy", "iam:AttachGroupPolicy"} <= set(attach["Action"])


def test_the_scheduler_only_starts_the_deploy():
    document = policies.scheduler_policy(account="123456789012", region="eu-north-1")
    (statement,) = document["Statement"]
    assert statement["Effect"] == "Allow" and statement["Action"] == "codebuild:StartBuild"
    assert statement["Resource"] == "arn:aws:codebuild:eu-north-1:123456789012:project/buldoz-bootstrap-deploy"
    assert policies.SCHEDULER_ROLE.startswith(policies.INFRA + "-")  # under the runner's hands-off deny

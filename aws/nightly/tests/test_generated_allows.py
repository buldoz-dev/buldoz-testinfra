"""The generated runner allows (aws/generated.py, snapshot
aws/generated-allows.json) against the hand-written ones (aws/policies.py),
action by action and offline — both sides are data in this repository. Like
buldoz-aws's CloudFormation cross-check, every difference must be explained
here or the test fails:

- a hand-written Allow statement is either covered (policies.GENERATED_COVERS:
  its actions in the generated documents, minus the pinned NOT_GENERATED
  residue) or kept (KEPT_BECAUSE says why it stays hand-written);
- a generated action no hand-written allow grants must be in GENERATED_ONLY,
  with where it is denied anyway, or why it needs no deny (deploy/tests/
  test_escalation.py proves those denies against the ceiling and the kept
  documents);
- every generated statement is scoped the way the hand-written ones are
  (prefix or test path, else the region, else read-only), WIDER_RESOURCE
  pinning the exceptions and what caps each.

The snapshot's currency against buldoz-aws (the generator reruns) is the last
test, skipped without buldoz_aws: run it from the buldoz-aws checkout
(README § Checks)."""

from __future__ import annotations

import fnmatch
import json
import re

import generated
import policies
import pytest

ACCOUNT, REGION = generated.SENTINEL_ACCOUNT, generated.SENTINEL_REGION
READ_VERBS = ("Get", "List", "Describe", "View", "BatchGet", "Head")

# hand-written Allow statements the generated documents do not replace, and why
KEPT_BECAUSE = {
    # runner_policy
    "Read": "infra (sts:GetCallerIdentity), the janitor's extra listers, and the by_owner "
            "lists the engine and the janitor share",
    "CloudControl": "the generic tier's generated answers put the handlers on resource any "
                    "(aws/generated.py says why that is not used); Cancel/ListResourceRequests "
                    "have no generated source",
    "RolesUnderTest": "the janitor lists a role's instance profiles before deleting it "
                      "(iam:ListInstanceProfilesForRole); iam:UpdateRoleDescription is unserved",
    "GitHubApp": "infra: the App key read, not provider-derived",
    "OwnLogs": "infra: the build's own log stream",
    "OwnBuilds": "infra: the sweep reads which nightly builds still run",
    # runner_infra_policy
    "InfraRead": "the by_owner lists plus the janitor's logs:DescribeLogStreams",
    "TestIamPassRole": "Phase A passes test roles to ec2/ecs-tasks/eks/events; the generated "
                       "documents cover only the native types' services (codebuild, lambda, scheduler)",
    # runner_native_policy
    "NativeRead": "the janitor's aws-nuke listers (iam:ListGroups, ses:DescribeActiveReceiptRuleSet "
                  "have no generated source) and the reads of every user and group they make",
    # Phase A (runner_net/svc/edge_policy): hand-written until the batches make the types native
    # (A1's Ec2NetworkingUnderTest is covered since buldoz-aws#37)
    **dict.fromkeys(
        ["NetRead", "Ec2InstancesUnderTest", "NatGatewaysUnderTest",
         "AutoScalingUnderTest", "ElbUnderTest", "SvcRead", "InstanceProfilesUnderTest",
         "OidcProvidersUnderTest", "AliasesUnderTest", "ParametersUnderTest", "SubscriptionsUnderTest",
         "RulesUnderTest", "AlarmsUnderTest", "RepositoriesUnderTest", "TablesUnderTest", "EcsUnderTest",
         "EcsTaskDefinitionLifecycle", "ApisUnderTest", "EdgeRead", "RegionalCreates", "GlobalCreates",
         "ZonesUnderTest", "CertificatesUnderTest", "CloudFrontUnderTest", "CognitoUnderTest",
         "RdsUnderTest", "EksUnderTest"],
        "phase-a: not a native type yet (buldoz-aws docs/plan/aws-coverage.md); generated with its batch"),
}

# actions of covered statements the generated documents do not grant: what the flip to
# "generated" removes from the runner, each on purpose (stale entries fail the test)
NOT_GENERATED = {
    "ec2:UpdateSecurityGroupRuleDescriptionsIngress": "the mapping updates rules with "
                                                      "ModifySecurityGroupRules (generated)",
    # A1 (Ec2NetworkingUnderTest; each reason is the mapping's own permissions note)
    "ec2:UpdateSecurityGroupRuleDescriptionsEgress": "SecurityGroupEgress changes a description "
                                                     "through ModifySecurityGroupRules (generated)",
    "ec2:ReplaceRoute": "the Route mapping re-creates a route on a target change; the in-place "
                        "ReplaceRoute returns with A4 (a second native target type to test it)",
    "ec2:ReplaceRouteTableAssociation": "both ends of an association are create-only: a change "
                                        "re-creates it (CloudFormation has no update handler either)",
    "iam:SetDefaultPolicyVersion": "the ManagedPolicy mapping creates a new version and deletes "
                                   "the old; it never sets a default by itself",
    "logs:UntagLogGroup": "legacy tag API; the mapping uses UntagResource (generated)",
    "logs:ListTagsLogGroup": "legacy tag API; the mapping uses ListTagsForResource (generated), and "
                             "so does the LogGroup sample's verify since the M7.5 trial (12-21: "
                             "AccessDenied under the generated documents); the hand side keeps it",
    "lambda:GetFunctionConcurrency": "the read is GetFunction/GetFunctionConfiguration, which "
                                     "return the concurrency",
}

# hand-written wildcards inside covered statements: by nature wider than the generated
# action set, which is the point of M7.5 (the provider says which actions are needed)
WILDCARDS_COVERED = {
    "s3:*": "BucketsUnderTest: the generated documents name the bucket actions the mappings call",
    "sqs:*": "QueuesUnderTest: the generated documents name the queue actions the mappings call",
}

# generated actions no hand-written allow grants, and what denies each anyway
# (deploy/tests/test_escalation.py evaluates these against the ceiling and the kept denies)
GENERATED_ONLY = {
    "iam:PutRolePermissionsBoundary": "the kept NoEscalation deny (policies.ESCALATION)",
    "iam:DeleteRolePermissionsBoundary": "the kept NoEscalation deny (policies.ESCALATION)",
    "iam:UpdateAssumeRolePolicy": "the kept NoEscalation deny (policies.ESCALATION)",
    "iam:DeleteUserPermissionsBoundary": "the kept NoEscalation deny (policies.ESCALATION), and the "
                                         "ceiling's BoundariesStay (the User mapping's unset)",
    "ec2:AcceptAddressTransfer": "the kept NoAddressTransfers deny (policies.ADDRESS_TRANSFERS; the "
                                 "EIP mapping's create when TransferAddress is set)",
    # no deny needed: region-bound like every EC2 write (Ec2UnderTest's rule), and the runner
    # can create no VPN gateway (no ec2:CreateVpnGateway anywhere), the account has none
    "ec2:AttachVpnGateway": "none needed: VPCGatewayAttachment's VpnGatewayId form, region-bound",
    "ec2:DetachVpnGateway": "none needed: with AttachVpnGateway above",
    "kms:PutKeyPolicy": "the ceiling's NoSharing (a key policy can open the key to another account)",
    "kms:CreateGrant": "the ceiling's GrantsOnlyThroughLambda (generated with kms:ViaService lambda)",
}

# generated statements whose resource is neither name- nor path-scoped and whose actions
# are not read-only: what bounds each (the region condition is checked separately)
WIDER_RESOURCE = {
    "iam:AttachRolePolicy": "role/*: a referenced role; the kept NoIamWritesElsewhere and "
                            "AttachTestPoliciesOnly denies cap it to the test path and policies",
    "iam:DetachRolePolicy": "role/*: with AttachRolePolicy above",
    "iam:DetachGroupPolicy": "group/*: a referenced group (ManagedPolicy.Groups); the ceiling's "
                             "IamWritesUnderTestPathOnly caps it to group/buldoz-test/*",
    "iam:DetachUserPolicy": "user/*: a referenced user (ManagedPolicy.Users); the ceiling caps it to "
                            "user/buldoz-test/*",
    # G1: a membership's group and a key's user are references (their names unknown to the
    # generator, so the path and name are both * — the renderer writes group/** and user/**)
    "iam:AddUserToGroup": "group/*: a referenced group; the kept NoUserWritesElsewhere deny "
                          "(policies.USER_WRITES) and the ceiling cap it to group/buldoz-test/*",
    "iam:RemoveUserFromGroup": "group/*: with AddUserToGroup above; the ceiling's "
                               "IamWritesUnderTestPathOnly caps it to group/buldoz-test/*",
    "iam:CreateAccessKey": "user/**: a referenced user; the kept NoUserWritesElsewhere deny and the "
                           "ceiling's UsersUnderTestPathOnly cap it to user/buldoz-test/*",
    "iam:UpdateAccessKey": "user/**: with CreateAccessKey above; the ceiling's "
                           "IamWritesUnderTestPathOnly caps it to user/buldoz-test/*",
    "iam:DeleteAccessKey": "user/**: with UpdateAccessKey above",
    "iam:PassRole": "role/*: per-service iam:PassedToService conditions (generated), and the kept "
                    "NoIamWritesElsewhere deny caps it to the test path",
    "s3:DeleteObject": "*/*: region-bound; the only non-test bucket, the state bucket, is under "
                       "the ceiling's HandsOffTheBootstrap",
    "s3:DeleteObjectVersion": "*/*: with DeleteObject above",
    "lambda:AddPermission": "function:*: region-bound; the ceiling's FunctionsForServicesOnly "
                            "caps the principal (the hand-written condition's job)",
    "lambda:RemovePermission": "function:*: region-bound, a referenced function",
    "lambda:CreateEventSourceMapping": "resource any (AWS authorizes the mapping actions on *, "
                                       "M7.5 trial 12-21): region-bound, ArnLike lambda:FunctionArn "
                                       "on function:* (the sample's function is a reference: its "
                                       "name is unknown to the generator, unlike the hand-written "
                                       "*bdzt* scope)",
    "lambda:UpdateEventSourceMapping": "resource any: with CreateEventSourceMapping above",
    "lambda:DeleteEventSourceMapping": "resource any: with CreateEventSourceMapping above, ArnLikeIfExists "
                                       "(a mapping being deleted or gone has no lambda:FunctionArn, night "
                                       "of 12-23)",
    "kms:CreateKey": "resource any (keys have no name): region-bound, as the hand-written "
                     "KeysUnderTest statement is",
}


def hand_docs() -> list[dict]:
    return [policies.runner_policy(account=ACCOUNT, region=REGION, secret_arn="sentinel-secret",
                                   log_group=policies.LOG_GROUP, ceiling_arn="sentinel-ceiling"),
            policies.runner_infra_policy(account=ACCOUNT, region=REGION),
            policies.runner_net_policy(account=ACCOUNT, region=REGION),
            policies.runner_svc_policy(account=ACCOUNT, region=REGION),
            policies.runner_edge_policy(account=ACCOUNT, region=REGION),
            policies.runner_native_policy(account=ACCOUNT, region=REGION, ceiling_arn="sentinel-ceiling")]


def _actions(statement) -> list[str]:
    value = statement.get("Action", [])
    return [value] if isinstance(value, str) else list(value)


def _resources(statement) -> list[str]:
    value = statement.get("Resource", [])
    return [value] if isinstance(value, str) else list(value)


def hand_allows() -> dict[str, dict]:
    return {s["Sid"]: s for d in hand_docs() for s in d["Statement"] if s["Effect"] == "Allow"}


def generated_statements() -> list[dict]:
    return [s for d in generated.load()["documents"] for s in d["policy"]["Statement"]]


def generated_actions() -> set[str]:
    return {a for s in generated_statements() for a in _actions(s)}


def _read_only(action: str) -> bool:
    return action.split(":", 1)[1].startswith(READ_VERBS)


# ---- the snapshot itself


def test_snapshot_documents_are_managed_policies():
    snapshot = generated.load()
    assert snapshot["documents"], "no generated documents"
    assert [d["name"] for d in snapshot["documents"]] == \
        [f"{generated.NAME_PREFIX}-{n}" for n in range(1, len(snapshot["documents"]) + 1)]
    sids = []
    for document in snapshot["documents"]:
        policy = document["policy"]
        assert len(json.dumps(policy, separators=(",", ":"))) < 6144  # characters, whitespace excluded
        assert policy["Version"] == "2012-10-17" and set(policy) == {"Version", "Statement"}
        for statement in policy["Statement"]:
            assert statement["Effect"] == "Allow"  # no guard: generated.py says why
            sids.append(statement["Sid"])
    assert len(set(sids)) == len(sids)
    assert {w["code"] for w in snapshot["warnings"]} <= {"split"}  # several documents is expected
    assert set(snapshot["meta"]) == {"mappings", "service_reference", "account", "region"}


def test_sentinels_are_substituted():
    documents = generated.documents(account="210987654321", region="eu-north-1")
    assert [name for name, _ in documents] == policies.GENERATED_RUNNER_POLICIES
    for _, policy in documents:
        text = json.dumps(policy)
        assert generated.SENTINEL_ACCOUNT not in text and generated.SENTINEL_REGION not in text
        assert "210987654321" in text and "eu-north-1" in text


def test_every_generated_statement_is_scoped():
    """The hand-written rule (test_policies): a write is bounded by the test prefix
    or path where the ARN carries a name, by the region otherwise; WIDER_RESOURCE
    pins each exception and what caps it."""
    wide_hit = set()
    for statement in generated_statements():
        resources = _resources(statement)
        named = all(re.search(r"bdzt|/buldoz-test/", r) for r in resources)
        region_bound = REGION in (statement.get("Condition", {}).get("StringEquals", {})
                                  .get("aws:RequestedRegion", []))
        for action in _actions(statement):
            if _read_only(action) or named or region_bound:
                continue
            assert action in WIDER_RESOURCE, (statement["Sid"], action, resources)
            wide_hit.add(action)
    # iam is global (no region condition), so its wide entries must all be exercised;
    # the region-bound ones (s3, lambda, kms) are documented but tripped only by the
    # resource rule when iam is involved — check them against the documents directly
    for action in WIDER_RESOURCE:
        granting = [s for s in generated_statements() if action in _actions(s)]
        assert granting, f"WIDER_RESOURCE is stale: {action} is not generated"
        assert any(not all(re.search(r"bdzt|/buldoz-test/", r) for r in _resources(s))
                   for s in granting), f"WIDER_RESOURCE is stale: {action} is name-scoped now"


# ---- the diff, both directions


def test_every_hand_written_allow_is_covered_or_kept():
    allows = hand_allows()
    assert set(KEPT_BECAUSE) | set(policies.GENERATED_COVERS) == set(allows)
    assert not set(KEPT_BECAUSE) & set(policies.GENERATED_COVERS)
    gen = generated_actions()
    missing, stale_not_generated = [], dict(NOT_GENERATED)
    for sid in sorted(policies.GENERATED_COVERS):
        for action in _actions(allows[sid]):
            if "*" in action:
                assert action in WILDCARDS_COVERED, (sid, action)
                service = action.split(":", 1)[0]
                assert any(a.startswith(f"{service}:") for a in gen), (sid, action)
            elif action in gen:
                pass
            elif action in stale_not_generated:
                stale_not_generated.pop(action)
            else:
                missing.append((sid, action))
    assert missing == [], f"covered hand-written actions the generated documents do not grant: {missing}"
    assert stale_not_generated == {}, f"NOT_GENERATED entries that are generated or gone: {stale_not_generated}"


def test_every_generated_only_action_is_pinned_with_its_deny():
    patterns = {a for s in hand_allows().values() for a in _actions(s)}

    def hand_grants(action: str) -> bool:
        return any(p == action or ("*" in p and fnmatch.fnmatchcase(action, p.replace("[", "[[]")))
                   for p in patterns)

    only = {a for a in generated_actions() if not hand_grants(a)}
    assert only == set(GENERATED_ONLY), only.symmetric_difference(set(GENERATED_ONLY))
    for action, reason in GENERATED_ONLY.items():
        if "NoEscalation" in reason:
            assert action in policies.ESCALATION, action  # the deny every mode keeps
        if "NoAddressTransfers" in reason:
            assert action in policies.ADDRESS_TRANSFERS, action


# ---- the "generated" mode's documents (main.py)


def test_without_generated_drops_the_covered_allows_and_nothing_else():
    documents = hand_docs()  # main.py strips all six
    covered_sids = {s["Sid"] for d in documents for s in d["Statement"]} & policies.GENERATED_COVERS
    assert covered_sids == policies.GENERATED_COVERS  # every covered Sid names a real statement
    for document in documents:
        stripped = policies.without_generated(document)
        kept = [s["Sid"] for s in stripped["Statement"]]
        assert not set(kept) & policies.GENERATED_COVERS
        assert [s["Sid"] for s in document["Statement"] if s["Sid"] not in policies.GENERATED_COVERS] == kept
        denies = [s["Sid"] for s in document["Statement"] if s["Effect"] == "Deny"]
        assert all(sid in kept for sid in denies)  # every deny survives the flip
        assert kept  # no document is left empty (IAM refuses an empty policy)
    for document in documents[3:5]:  # A2-A5's svc and edge documents: no native type yet
        assert policies.without_generated(document) == document


def test_the_runner_stays_under_the_managed_policy_quota():
    """The six hand-written documents (stripped, never dropped: each keeps a deny or a
    janitor read) + the generated ones (4 with A1 and G1), within 10 managed policies a
    role: the old default. The account's quota reads 20 (Service Quotas L-0DA4ABF3,
    12-23), so the next batches have room; past 10, check it again before relying on it."""
    assert policies.GENERATED_RUNNER_POLICIES == generated.document_names()
    assert set(policies.GENERATED_RUNNER_POLICIES) <= policies.INFRA_NAMES
    assert all(name.startswith(f"{policies.INFRA}-") for name in policies.GENERATED_RUNNER_POLICIES)
    assert len(policies.RUNNER_POLICIES) + len(policies.GENERATED_RUNNER_POLICIES) <= 10


# ---- currency (buldoz-aws's environment only: README § Checks)


def test_snapshot_is_current_with_the_provider():
    """The snapshot is what the generator gives from the buldoz-aws checkout next
    to this repository; regenerate with ``aws/generated.py --write`` and review."""
    pytest.importorskip("buldoz_aws")
    assert generated.generate() == generated.load()

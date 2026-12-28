"""IAM documents of the Buldoz stack test-infra (buldoz-aws docs/plan/m4-real-aws.md
§ Security), as plain functions so they are unit-tested without a synth. The
bootstrap's documents (ceiling, deploy role) are in bootstrap.cfn.yaml.

The nightly runner (the CodeBuild project's role, bounded by the bootstrap's
ceiling) may:

- create, change and delete the types under test, in the test region only;
- for name-scoped services, only names carrying the test prefix (``bdzt``);
- create roles and managed policies only under ``/buldoz-test/`` (roles only
  with the ceiling as permissions boundary: the ceiling itself denies any other
  ``CreateRole``, so bounded roles create bounded roles), attach only those
  policies, pass those roles only to CodeBuild, Scheduler and Lambda; no boundary
  change, no ``sts:AssumeRole``. Whatever permissions a test role gets, the
  ceiling caps it;
- create IAM users (with the ceiling as boundary), their access keys and IAM
  groups under ``/buldoz-test/`` only, names carrying the prefix (G1); never a
  password. A test user can call nothing (the ceiling's ``TestUsersNeverAct``),
  so its key is inert;
- read every object of the types it lists (roles, buckets' configuration,
  topics, keys): finding the owned ones reads them all, and one unreadable
  object makes the list incomplete (``--strict`` refuses, rebuild and the
  sweep miss the type);
- read the GitHub App secret and write its own logs.

The nightly janitor (nightly/janitor.py, aws-nuke) runs as the runner too: it
lists with the reads above (a few added for it) and deletes with the types'
own permissions, so it reaches no further than the tests.

Explicit denies repeat the escalation limits and protect the infrastructure's
own roles and policies (``/buldoz-test/buldoz-nightly-*``, under the path the
tests' roles share: anything but reading them), whatever a later allow says.

The runner's documents are not the limit: a role the tests create may get any
policy (``iam:PutRolePolicy`` of ``*``), so what no bounded role may do is in
the ceiling (bootstrap.cfn.yaml): test-infra itself (``HandsOffTestInfra``:
its roles, policies, project, log group and schedule, not changed, passed nor
assumed), the GitHub App key and the nightly's log lines (``OnlyTheRunner``),
sharing with another account (``NoSharing``). deploy/tests/test_escalation.py
evaluates the documents together and plays the known attack paths.
"""

from __future__ import annotations

from typing import Any

import generated

PREFIX = "bdzt"
ROLE_PATH = "/buldoz-test/"
INFRA = "buldoz-nightly"  # names of test-infra's own roles, policies, project, log group
NIGHTLY_PROJECT = f"{INFRA}-aws"
# The tests take ~29 min, the sweep ~3 min per stack a failed night leaves (one
# rebuild each): 45 min was not enough on 12-16, the build timed out before
# report.py. sweep.py runs before the tests, 10 min at most; janitor.py spends
# what is left but a reserve for the report (BULDOZ_NIGHTLY_TIMEOUT_MINUTES,
# main.py). Also the deploy's StartBuild
# override (deploy.py start_nightly): every build so far ran with 45 although
# the project said 60, then 90 (buldoz-aws docs/plan/m4-real-aws.md § third night).
NIGHTLY_TIMEOUT_MINUTES = 90
SCHEDULER_ROLE = f"{INFRA}-scheduler"  # the bootstrap's ceiling lets only this role start the deploy
RUNNER_ROLE = f"{INFRA}-runner"  # the nightly project's role; its managed policies (6144 chars each):
# runner_policy, runner_infra_policy (M4), then Phase A (buldoz-aws docs/plan/aws-coverage.md
# § Permissions, split by service family): net = EC2 networking and compute, Auto Scaling,
# ELBv2 (A1, A5); svc = IAM additions, KMS alias, SSM, SNS subscriptions, Events, CloudWatch,
# ECR, DynamoDB, ECS, API Gateway (A2, A3); edge = Route 53, ACM, CloudFront, Cognito, RDS,
# EKS (A4, A5).
# native = the G batches (buldoz-aws docs/plan/aws-coverage.md: the types Cloud Control cannot
# provision, served natively): G1 IAM users, groups and keys, SES receipt rules, EC2 network
# ACLs, DocumentDB clusters.
RUNNER_POLICIES = [RUNNER_ROLE, f"{INFRA}-runner-infra", f"{INFRA}-runner-net", f"{INFRA}-runner-svc",
                   f"{INFRA}-runner-edge", f"{INFRA}-runner-native"]
# M7.5 (engine 18 § Build order): the provider-generated allow documents (aws/generated.py,
# snapshot aws/generated-allows.json), attached only under `runner_allows = "generated"`
# (buldoz.toml; main.py). The names carry the INFRA prefix: the janitor keeps them, the
# ceiling's HandsOffTestInfra and HandsOffTheInfrastructure below protect them.
GENERATED_RUNNER_POLICIES = generated.document_names()
LOG_GROUP = f"/buldoz/{INFRA}"
DEPLOY_SCHEDULE = f"{INFRA}-deploy"
# every name test-infra gives (main.py), exactly: the janitor keeps these and nothing
# else of the tests' namespace (a test object merely containing "buldoz-nightly" goes).
# The generated policies' names are listed whether or not the mode is on: unused names
# keep nothing alive, and the set stays one constant.
INFRA_NAMES = frozenset({RUNNER_ROLE, *RUNNER_POLICIES, *GENERATED_RUNNER_POLICIES, SCHEDULER_ROLE,
                         NIGHTLY_PROJECT, LOG_GROUP, DEPLOY_SCHEDULE})
DEPLOY_PROJECT = "buldoz-bootstrap-deploy"  # bootstrap.cfn.yaml

EC2_TYPES_UNDER_TEST = [
    "ec2:CreateVpc", "ec2:DeleteVpc", "ec2:ModifyVpcAttribute",
    "ec2:CreateSubnet", "ec2:DeleteSubnet", "ec2:ModifySubnetAttribute",
    "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
    "ec2:AuthorizeSecurityGroupIngress", "ec2:RevokeSecurityGroupIngress",
    "ec2:AuthorizeSecurityGroupEgress", "ec2:RevokeSecurityGroupEgress",
    "ec2:ModifySecurityGroupRules", "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
    "ec2:CreateTags", "ec2:DeleteTags",
]
CLOUD_CONTROL = [
    "cloudformation:CreateResource", "cloudformation:GetResource", "cloudformation:UpdateResource",
    "cloudformation:DeleteResource", "cloudformation:ListResources",
    "cloudformation:GetResourceRequestStatus", "cloudformation:ListResourceRequests",
    "cloudformation:CancelResourceRequest",
]
# AWS::KMS::Key (mappings/AWS/KMS/Key.yaml): keys have no name to scope by, so the
# region bounds them like EC2. No PutKeyPolicy (a key policy can open a key to other
# accounts, like a bucket policy) and no use of the keys (Encrypt, Decrypt, grants).
KEYS_UNDER_TEST = [
    "kms:CreateKey", "kms:DescribeKey", "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListResourceTags",
    "kms:EnableKey", "kms:DisableKey", "kms:EnableKeyRotation", "kms:DisableKeyRotation",
    "kms:UpdateKeyDescription", "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion",
]
# AWS::SNS::Topic (mappings/AWS/SNS/Topic.yaml), on names carrying the prefix. No
# AddPermission (a topic policy shared with other accounts).
TOPICS_UNDER_TEST = [
    "sns:CreateTopic", "sns:DeleteTopic", "sns:GetTopicAttributes", "sns:SetTopicAttributes",
    "sns:TagResource", "sns:UntagResource", "sns:ListTagsForResource",
]
# Reads a list makes on every object of a type to find the owned ones (by_owner:
# observe, `state rebuild`, the sweep). A read it may not make leaves the list
# incomplete, so the engine's `--strict` refuses and a rebuild misses the type:
# every object of the listed types must be readable (READS, BUCKET_READS).
BUCKET_READS = [  # mappings/AWS/S3/Bucket.yaml `read` (HeadBucket needs s3:ListBucket)
    "s3:ListBucket", "s3:GetBucketTagging", "s3:GetBucketPublicAccessBlock", "s3:GetEncryptionConfiguration",
    "s3:GetBucketVersioning", "s3:GetBucketOwnershipControls", "s3:GetBucketObjectLockConfiguration",
]
# Every read a list makes on the objects of the types it lists, account- or
# region-wide (Get/List/Describe/View only); INFRA_READS: the M4 types'.
READS = [
    "sts:GetCallerIdentity", "tag:GetResources", "ec2:Describe*", "sqs:ListQueues", "s3:ListAllMyBuckets",
    "kms:ListKeys", "sns:ListTopics", "sns:GetTopicAttributes", "sns:ListTagsForResource",
    "iam:ListRoles", "iam:GetRole", "iam:ListRoleTags", *[
        # the janitor (nightly/janitor.py, aws-nuke) lists the same types with these too; its
        # deletes are the ones the tests' types already have (on *bdzt* names, the test path)
        "iam:ListAccountAliases", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "kms:ListAliases",
        "kms:ListGrants", "sqs:ListQueueTags"],
]
INFRA_READS = [
    "iam:ListPolicies", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyTags", "iam:ListEntitiesForPolicy",
    "logs:DescribeLogGroups", "logs:ListTagsForResource", "secretsmanager:ListSecrets", "codebuild:ListProjects",
    "codebuild:BatchGetProjects", "scheduler:ListSchedules", "scheduler:GetSchedule", "budgets:ViewBudget",
    "budgets:ListTagsForResource", "logs:DescribeLogStreams",  # the janitor's
]
# Roles and managed policies under ROLE_PATH: what the IAM types under test do,
# AWS::IAM::ManagedPolicy included (create, version, attach to a test role).
TEST_ROLE_ACTIONS = [
    "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole", "iam:UpdateRoleDescription", "iam:TagRole", "iam:UntagRole", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies",
    "iam:ListInstanceProfilesForRole",
]
TEST_ROLE_POLICY_ACTIONS = [  # permissions of a test role (runner_infra_policy)
    "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:GetRolePolicy",
]
TEST_POLICY_ACTIONS = [
    "iam:CreatePolicy", "iam:DeletePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion",
    "iam:SetDefaultPolicyVersion", "iam:ListPolicyVersions", "iam:TagPolicy", "iam:UntagPolicy",
]
# Granted under ROLE_PATH only (TestIam*), denied anywhere else (NoIamWritesElsewhere):
# a role or policy the tests create may carry permissions, the ceiling caps them all.
TEST_PATH_ONLY = [
    "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
    "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
    "iam:SetDefaultPolicyVersion", "iam:PassRole",
]
# the infra types' roles (test_infra_types), the functions' (test_lambda), and Phase A's:
# EC2 instance profiles, ECS task and execution roles, EKS cluster and node roles, Events
# rule targets. Not yet passed (no Phase A property serves them; add with the property):
# monitoring.rds.amazonaws.com (RDS enhanced monitoring), cognito-idp SMS, apigateway logs.
PASSED_TO = ["codebuild.amazonaws.com", "scheduler.amazonaws.com", "lambda.amazonaws.com",
             "ec2.amazonaws.com", "ecs-tasks.amazonaws.com", "eks.amazonaws.com", "events.amazonaws.com"]
# M4 infrastructure types (test_infra_types), on names carrying the prefix
# (runner_infra_policy: one managed policy holds 6144 characters at most).
LOG_GROUPS_UNDER_TEST = [
    "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy", "logs:DeleteRetentionPolicy",
    "logs:TagResource", "logs:UntagResource", "logs:TagLogGroup", "logs:UntagLogGroup", "logs:ListTagsLogGroup",
]
SECRETS_UNDER_TEST = [  # containers only: never a secret value (no Get/PutSecretValue)
    "secretsmanager:CreateSecret", "secretsmanager:UpdateSecret", "secretsmanager:DeleteSecret",
    "secretsmanager:DescribeSecret", "secretsmanager:TagResource", "secretsmanager:UntagResource",
]
# AWS::Lambda::Function and ::Permission (mappings/AWS/Lambda), on function names
# carrying the prefix. A permission may only name a service principal (no other
# account: like a bucket or key policy, it would share the function).
FUNCTIONS_UNDER_TEST = [
    "lambda:CreateFunction", "lambda:DeleteFunction", "lambda:UpdateFunctionConfiguration",
    "lambda:UpdateFunctionCode", "lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency",
    "lambda:TagResource", "lambda:UntagResource", "lambda:RemovePermission",
]
# AWS::Lambda::EventSourceMapping: a mapping has no name (a UUID), so it is bound by
# the function it feeds (lambda:FunctionArn); tags on the mappings of the region.
MAPPINGS_UNDER_TEST = ["lambda:CreateEventSourceMapping", "lambda:UpdateEventSourceMapping",
                       "lambda:DeleteEventSourceMapping"]
MAPPING_TAGS = ["lambda:TagResource", "lambda:UntagResource"]
LAMBDA_READS = [  # a list reads every function and mapping of the region (by_owner)
    "lambda:ListFunctions", "lambda:GetFunction", "lambda:GetFunctionConfiguration", "lambda:ListTags",
    "lambda:GetPolicy", "lambda:ListEventSourceMappings", "lambda:GetEventSourceMapping",
    "lambda:GetFunctionConcurrency",
]
# sweep.py: the nightly project's builds still running (their stores are not swept)
OWN_BUILDS = ["codebuild:ListBuildsForProject", "codebuild:BatchGetBuilds"]
PROJECTS_UNDER_TEST = ["codebuild:CreateProject", "codebuild:UpdateProject", "codebuild:DeleteProject"]
SCHEDULES_UNDER_TEST = ["scheduler:CreateSchedule", "scheduler:UpdateSchedule", "scheduler:DeleteSchedule"]
BUDGETS_UNDER_TEST = ["budgets:ModifyBudget", "budgets:TagResource", "budgets:UntagResource"]
ESCALATION = [  # denied everywhere, test path included
    "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary",
    "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "sts:AssumeRole",
    # a role's trust is set once, at create (no test changes it): a later change is how
    # a role would be opened to another account or to one of test-infra's (the ceiling's
    # NoSharing denies it too)
    "iam:UpdateAssumeRolePolicy",
]

# ---- Phase A (buldoz-aws docs/plan/aws-coverage.md § Phase A, batches A1-A5). Each list
# is the type's CloudFormation handler permissions (the archive the draft generator reads),
# minus what is unserved or denied by design; the comments say what was left out and why.
# A6 (S3::BucketPolicy) is NOT here: the ceiling change (bootstrap.cfn.yaml,
# BucketPoliciesOnTestBucketsOnly) landed first, the runner's own allows (and lifting its
# NoBucketExposure deny) come with that batch. IAM::User came with G1 (runner_native_policy).

# A1 networking + A1 keys/templates (AWS::EC2::InternetGateway, VPCGatewayAttachment,
# RouteTable, Route, SubnetRouteTableAssociation, EIP, SecurityGroupEgress, VPCEndpoint,
# KeyPair, LaunchTemplate): EC2 objects have generated ids, so the region bounds them like
# EC2_TYPES_UNDER_TEST. Left out: ec2:AttachVpnGateway/DetachVpnGateway (no VPN gateways
# under test), vpc-lattice:* and vpce:AllowMultiRegion (lattice associations and
# multi-region endpoints unserved), ec2:AcceptAddressTransfer (a transfer shares an EIP
# with another account), ssm:PutParameter/DeleteParameter of EC2::KeyPair (CloudFormation's
# handler stores the private key in SSM; the mapping returns it from CreateKeyPair).
EC2_NETWORKING_UNDER_TEST = [
    "ec2:CreateInternetGateway", "ec2:DeleteInternetGateway", "ec2:AttachInternetGateway", "ec2:DetachInternetGateway",
    "ec2:CreateRouteTable", "ec2:DeleteRouteTable", "ec2:CreateRoute", "ec2:ReplaceRoute", "ec2:DeleteRoute",
    "ec2:AssociateRouteTable", "ec2:DisassociateRouteTable", "ec2:ReplaceRouteTableAssociation",
    "ec2:AllocateAddress", "ec2:ReleaseAddress", "ec2:AssociateAddress", "ec2:DisassociateAddress",
    "ec2:UpdateSecurityGroupRuleDescriptionsEgress",  # SecurityGroupEgress; the rest is Ec2UnderTest
    "ec2:CreateVpcEndpoint", "ec2:ModifyVpcEndpoint", "ec2:DeleteVpcEndpoints",
    "ec2:CreateKeyPair", "ec2:ImportKeyPair", "ec2:DeleteKeyPair",
    "ec2:CreateLaunchTemplate", "ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate",
    "ec2:DeleteLaunchTemplate",
]
# A4 AWS::EC2::Instance, region-bound like the rest of EC2. Left out: ssm:*Association
# (SSMAssociations unserved), iam:PassRole is TestIamPassRole (ec2.amazonaws.com).
EC2_INSTANCES_UNDER_TEST = [
    "ec2:RunInstances", "ec2:TerminateInstances", "ec2:StartInstances", "ec2:StopInstances",
    "ec2:ModifyInstanceAttribute", "ec2:ModifyInstanceCreditSpecification", "ec2:ModifyInstanceMetadataOptions",
    "ec2:ModifyInstanceMaintenanceOptions", "ec2:ModifyInstancePlacement", "ec2:ModifyPrivateDnsNameOptions",
    "ec2:MonitorInstances", "ec2:UnmonitorInstances", "ec2:AttachVolume", "ec2:DetachVolume",
    "ec2:AssociateIamInstanceProfile", "ec2:DisassociateIamInstanceProfile", "ec2:ReplaceIamInstanceProfileAssociation",
]
# A5 AWS::EC2::NatGateway.
NAT_GATEWAYS_UNDER_TEST = [
    "ec2:CreateNatGateway", "ec2:DeleteNatGateway", "ec2:AssociateNatGatewayAddress",
    "ec2:DisassociateNatGatewayAddress", "ec2:AssignPrivateNatGatewayAddress", "ec2:UnassignPrivateNatGatewayAddress",
]
# A4 AWS::AutoScaling::AutoScalingGroup: the group's ARN carries its name, so the prefix
# scopes it. Left out: Attach/DetachLoadBalancers (classic ELB unserved), autoscaling
# notifications and cloudwatch:PutMetricAlarm of the handler (unserved properties).
AUTO_SCALING_UNDER_TEST = [
    "autoscaling:CreateAutoScalingGroup", "autoscaling:UpdateAutoScalingGroup", "autoscaling:DeleteAutoScalingGroup",
    "autoscaling:CreateOrUpdateTags", "autoscaling:DeleteTags", "autoscaling:SetDesiredCapacity",
    "autoscaling:EnableMetricsCollection", "autoscaling:DisableMetricsCollection",
    "autoscaling:SuspendProcesses", "autoscaling:ResumeProcesses",
    "autoscaling:PutLifecycleHook", "autoscaling:DeleteLifecycleHook",
    "autoscaling:AttachLoadBalancerTargetGroups", "autoscaling:DetachLoadBalancerTargetGroups",
    "autoscaling:AttachTrafficSources", "autoscaling:DetachTrafficSources",
    "autoscaling:StartInstanceRefresh", "autoscaling:CancelInstanceRefresh",
]
# A5 AWS::ElasticLoadBalancingV2::{LoadBalancer,TargetGroup,Listener,ListenerRule}: every
# ELBv2 ARN carries a name (a listener's and a rule's: their load balancer's), so one
# prefix resource covers the four types. Left out: ModifyCapacityReservation, ModifyIpPools
# (unserved), classic ELB entirely.
ELB_UNDER_TEST = [
    "elasticloadbalancing:CreateLoadBalancer", "elasticloadbalancing:DeleteLoadBalancer",
    "elasticloadbalancing:SetSecurityGroups", "elasticloadbalancing:SetSubnets",
    "elasticloadbalancing:SetIpAddressType", "elasticloadbalancing:ModifyLoadBalancerAttributes",
    "elasticloadbalancing:CreateTargetGroup", "elasticloadbalancing:DeleteTargetGroup",
    "elasticloadbalancing:ModifyTargetGroup", "elasticloadbalancing:ModifyTargetGroupAttributes",
    "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets",
    "elasticloadbalancing:CreateListener", "elasticloadbalancing:DeleteListener",
    "elasticloadbalancing:ModifyListener", "elasticloadbalancing:ModifyListenerAttributes",
    "elasticloadbalancing:CreateRule", "elasticloadbalancing:DeleteRule", "elasticloadbalancing:ModifyRule",
    "elasticloadbalancing:SetRulePriorities", "elasticloadbalancing:AddTags", "elasticloadbalancing:RemoveTags",
]
# A2 AWS::IAM::InstanceProfile, under the test path only (the ceiling's
# IamWritesUnderTestPathOnly already lists instance-profile/buldoz-test/*).
# AWS::IAM::RolePolicy is TEST_ROLE_POLICY_ACTIONS already.
INSTANCE_PROFILES_UNDER_TEST = [
    "iam:CreateInstanceProfile", "iam:DeleteInstanceProfile", "iam:AddRoleToInstanceProfile",
    "iam:RemoveRoleFromInstanceProfile", "iam:TagInstanceProfile", "iam:UntagInstanceProfile",
]
# A2 AWS::IAM::OIDCProvider, on provider URLs carrying the prefix (an OIDC provider has no
# path, so the URL is the only name to scope by; the samples use *bdzt* host names).
# CAUTION: the ceiling's IamWritesUnderTestPathOnly denies every iam write outside
# role/policy/instance-profile under /buldoz-test/, oidc-provider included, so these
# writes stay dead until the owner adds oidc-provider/*bdzt* to that NotResource
# (a third bootstrap row, not part of the decided change: flagged in the PR).
OIDC_PROVIDERS_UNDER_TEST = [
    "iam:CreateOpenIDConnectProvider", "iam:DeleteOpenIDConnectProvider",
    "iam:AddClientIDToOpenIDConnectProvider", "iam:RemoveClientIDFromOpenIDConnectProvider",
    "iam:UpdateOpenIDConnectProviderThumbprint", "iam:TagOpenIDConnectProvider", "iam:UntagOpenIDConnectProvider",
]
# A2 AWS::KMS::Alias on prefixed alias names; kms:CreateAlias and UpdateAlias also check
# the target key, which has no name: every key of the region (KEYS_UNDER_TEST's bound).
ALIASES_UNDER_TEST = ["kms:CreateAlias", "kms:UpdateAlias", "kms:DeleteAlias"]
# A2 AWS::SSM::Parameter on prefixed names. GetParameter(s) here and not in the reads: a
# SecureString's value comes back decrypted, so values stay readable for *bdzt* test
# parameters only (they are the tests' own data; unlike Secrets Manager values, the read
# is the type's own verify path).
PARAMETERS_UNDER_TEST = [
    "ssm:PutParameter", "ssm:DeleteParameter", "ssm:GetParameter", "ssm:GetParameters",
    "ssm:AddTagsToResource", "ssm:RemoveTagsFromResource", "ssm:ListTagsForResource",
]
# A2 AWS::SNS::Subscription: a subscription's ARN is its topic's plus a UUID, so the
# topics' prefix resource covers it (no cross-account topic: the account is in the ARN).
SUBSCRIPTIONS_UNDER_TEST = ["sns:Subscribe", "sns:Unsubscribe", "sns:SetSubscriptionAttributes"]
# A2 AWS::Events::Rule on the default bus (rule/<name>), prefixed names; a custom-bus
# rule's ARN (rule/<bus>/<name>) is covered when the bus name carries the prefix.
EVENTS_RULES_UNDER_TEST = [
    "events:PutRule", "events:DeleteRule", "events:EnableRule", "events:DisableRule",
    "events:PutTargets", "events:RemoveTargets", "events:DescribeRule", "events:ListTargetsByRule",
    "events:TagResource", "events:UntagResource", "events:ListTagsForResource",
]
# A2 AWS::CloudWatch::Alarm on prefixed names (alarm:<name>).
ALARMS_UNDER_TEST = [
    "cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:EnableAlarmActions",
    "cloudwatch:DisableAlarmActions", "cloudwatch:TagResource", "cloudwatch:UntagResource",
    "cloudwatch:ListTagsForResource",
]
# A2 AWS::ECR::Repository on prefixed names. Left out: SetRepositoryPolicy and
# DeleteRepositoryPolicy (a repository policy can open the repository to another account:
# the same exposure the ceiling's NoSharing closes for buckets, keys and topics) and
# kms:CreateGrant (a KMS-encrypted repository; GrantsOnlyThroughLambda denies the grant:
# the samples use the default AES256 encryption).
ECR_UNDER_TEST = [
    "ecr:CreateRepository", "ecr:DeleteRepository", "ecr:PutImageScanningConfiguration",
    "ecr:PutImageTagMutability", "ecr:PutLifecyclePolicy", "ecr:DeleteLifecyclePolicy",
    "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy", "ecr:TagResource", "ecr:UntagResource",
    "ecr:ListTagsForResource",
]
# A2 AWS::DynamoDB::Table on prefixed names (indexes and streams are table/<name>/...).
# Left out: the data plane (Put/Get/Delete/Query/Scan: the import path, unserved), table
# replicas (another region: the ceiling denies it), Kinesis streaming, kms grants,
# resource policies (sharing) and iam:CreateServiceLinkedRole (the ceiling denies any iam
# write outside the test path; the account's SLRs exist or are made by the owner once).
DYNAMODB_UNDER_TEST = [
    "dynamodb:CreateTable", "dynamodb:UpdateTable", "dynamodb:DeleteTable",
    "dynamodb:UpdateTimeToLive", "dynamodb:UpdateContinuousBackups", "dynamodb:UpdateContributorInsights",
    "dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:ListTagsOfResource",
]
# A3/A4 AWS::ECS::{Cluster,TaskDefinition,Service}: every ECS ARN carries a name (a
# service's: its cluster's), so one prefix resource covers them; DeregisterTaskDefinition
# takes no resource (ECS_LIFECYCLE, region-bound). iam:PassRole (task and execution
# roles): TestIamPassRole, ecs-tasks.amazonaws.com. No account settings (account-wide).
ECS_UNDER_TEST = [
    "ecs:CreateCluster", "ecs:UpdateCluster", "ecs:UpdateClusterSettings", "ecs:PutClusterCapacityProviders",
    "ecs:DeleteCluster", "ecs:RegisterTaskDefinition", "ecs:DeleteTaskDefinitions",
    "ecs:CreateService", "ecs:UpdateService", "ecs:DeleteService",
    "ecs:TagResource", "ecs:UntagResource", "ecs:ListTagsForResource",
]
ECS_LIFECYCLE = ["ecs:DeregisterTaskDefinition"]  # resource "*" in the Service Authorization Reference
# A3 AWS::ApiGateway::{RestApi,Resource,Method,Deployment} and AWS::ApiGatewayV2::
# {Api,Integration,Route,Stage}: one IAM action per HTTP verb, on path-shaped ARNs with
# no account id and generated API ids, so the region and the paths (/restapis, /apis,
# /tags) are the whole scope: the runner can touch every API of the test account's
# region (there is none but the tests'). Left out: apigateway:UpdateRestApiPolicy (a
# REST API resource policy can grant another account: NoSharing's exposure).
APIGATEWAY_VERBS = ["apigateway:GET", "apigateway:POST", "apigateway:PATCH", "apigateway:PUT", "apigateway:DELETE"]
# A4 AWS::Route53::{HostedZone,RecordSet}: zone ids are generated and route53 is global
# (exempt from the ceiling's ThisRegionOnly), so hostedzone/* is the scope: every zone of
# the dedicated account is a test zone but the delegated validation subdomain, which the
# janitor's scope filter and guard keep (no prefix in its name). Left out: query logging,
# zone VPC association and hosted-zone tier/features (unserved properties).
ZONES_UNDER_TEST = [
    "route53:DeleteHostedZone", "route53:UpdateHostedZoneComment", "route53:ChangeTagsForResource",
    "route53:ChangeResourceRecordSets",
]
# A4 AWS::CertificateManager::Certificate: certificate ids are generated; acm is regional,
# so certificate/* of the region and account is the scope. RequestCertificate takes no
# resource: REGIONAL_CREATES. acm-pca is not under test (private CAs).
CERTIFICATES_UNDER_TEST = [
    "acm:DeleteCertificate", "acm:AddTagsToCertificate", "acm:RemoveTagsFromCertificate",
    "acm:UpdateCertificateOptions", "acm:RenewCertificate",
]
# A4 AWS::CloudFront::{Distribution,OriginAccessControl}: ids are generated and the
# service is global (exempt from ThisRegionOnly), so the account-scoped ARNs are the
# scope. The creates take no resource: GLOBAL_CREATES. Left out: staging/continuous
# deployment, connection groups and VPC origins (unserved properties).
CLOUDFRONT_UNDER_TEST = [
    "cloudfront:UpdateDistribution", "cloudfront:DeleteDistribution",
    "cloudfront:TagResource", "cloudfront:UntagResource",
    "cloudfront:UpdateOriginAccessControl", "cloudfront:DeleteOriginAccessControl",
]
# A4 AWS::Cognito::{UserPool,UserPoolClient}: pool ids are generated; userpool/* of the
# region and account is the scope, and a client lives under its pool. CreateUserPool takes
# no resource: REGIONAL_CREATES. Left out: iam:CreateServiceLinkedRole, kms (CustomSender
# emails), secretsmanager (managed client secrets) and sns/PassRole (SMS): unserved.
COGNITO_UNDER_TEST = [
    "cognito-idp:UpdateUserPool", "cognito-idp:DeleteUserPool", "cognito-idp:SetUserPoolMfaConfig",
    "cognito-idp:AddCustomAttributes", "cognito-idp:TagResource", "cognito-idp:UntagResource",
    "cognito-idp:CreateUserPoolClient", "cognito-idp:UpdateUserPoolClient", "cognito-idp:DeleteUserPoolClient",
]
# A5 AWS::RDS::{DBInstance,DBSubnetGroup} on prefixed names; CreateDBInstance also checks
# the subnet group and, when named, the parameter and option groups (the samples use the
# defaults: pg:default*, og:default*). Left out: read replicas, snapshots and restores
# (the samples skip the final snapshot; replace is Floci-only, plan § Decided (6)),
# kms grants (default storage encryption key only) and iam:CreateServiceLinkedRole.
RDS_UNDER_TEST = [
    "rds:CreateDBInstance", "rds:ModifyDBInstance", "rds:DeleteDBInstance", "rds:RebootDBInstance",
    "rds:CreateDBSubnetGroup", "rds:ModifyDBSubnetGroup", "rds:DeleteDBSubnetGroup",
    "rds:AddTagsToResource", "rds:RemoveTagsFromResource",
]
# A5 AWS::EKS::{Cluster,Nodegroup} on prefixed names (cluster/<name>,
# nodegroup/<cluster>/<name>/<uuid>). CreateCluster takes no resource: REGIONAL_CREATES.
# The cluster and node roles go through TestIamPassRole (eks, ec2); nodegroups run
# instances with EC2_INSTANCES_UNDER_TEST's region-bound actions. Left out: access
# entries, addons, Fargate and identity provider configs (unserved properties).
EKS_UNDER_TEST = [
    "eks:UpdateClusterConfig", "eks:UpdateClusterVersion", "eks:DeleteCluster",
    "eks:CreateNodegroup", "eks:UpdateNodegroupConfig", "eks:UpdateNodegroupVersion", "eks:DeleteNodegroup",
    "eks:TagResource", "eks:UntagResource",
]
# Creates that take no resource ARN in the Service Authorization Reference. Regional
# services get the region condition like EC2; route53 and cloudfront are global (the
# ceiling's ThisRegionOnly exempts them), so their creates are the one wildcard-resource
# allow without a condition (test_policies pins this list, nothing may join it quietly):
# what they make is reachable only through the account- or zone-scoped statements above.
REGIONAL_CREATES = ["acm:RequestCertificate", "cognito-idp:CreateUserPool", "eks:CreateCluster"]
GLOBAL_CREATES = ["route53:CreateHostedZone", "cloudfront:CreateDistribution",
                  "cloudfront:CreateDistributionWithTags", "cloudfront:CreateOriginAccessControl"]
# Reads of the Phase A services (Get/List/Describe only, account- or region-wide: a list
# reads every object of its type, READS' rule). NET_READS/SVC_READS/EDGE_READS go with
# their family's policy; the janitor's listers (aws-nuke resources/*.go) use them too.
NET_READS = ["autoscaling:Describe*", "elasticloadbalancing:Describe*"]
SVC_READS = [
    "iam:GetInstanceProfile", "iam:ListInstanceProfiles", "iam:GetOpenIDConnectProvider",
    "iam:ListOpenIDConnectProviders", "iam:ListOpenIDConnectProviderTags",
    "ssm:DescribeParameters", "ssm:ListTagsForResource", "sns:ListSubscriptions",
    "sns:GetSubscriptionAttributes",  # a list reads every subscription (by_owner)
    "events:ListRules", "events:DescribeRule", "events:ListTargetsByRule", "events:ListTagsForResource",
    "events:ListEventBuses",  # aws-nuke's CloudWatchEventsRule/Target listers walk the buses first (run of 12-21)
    "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource",
    "ecr:DescribeRepositories", "ecr:ListTagsForResource",
    "dynamodb:ListTables", "dynamodb:Describe*", "dynamodb:ListTagsOfResource",
    "ecs:List*", "ecs:Describe*",
]
EDGE_READS = [
    "route53:ListHostedZones", "route53:GetHostedZone", "route53:GetChange", "route53:ListResourceRecordSets",
    "route53:ListTagsForResource", "acm:ListCertificates", "acm:DescribeCertificate", "acm:ListTagsForCertificate",
    "acm:GetCertificate", "cloudfront:ListDistributions", "cloudfront:GetDistribution",
    "cloudfront:GetDistributionConfig", "cloudfront:ListTagsForResource", "cloudfront:ListOriginAccessControls",
    "cloudfront:GetOriginAccessControl", "cognito-idp:ListUserPools", "cognito-idp:DescribeUserPool",
    "cognito-idp:GetUserPoolMfaConfig", "cognito-idp:ListUserPoolClients", "cognito-idp:DescribeUserPoolClient",
    "cognito-idp:ListTagsForResource", "rds:Describe*", "rds:ListTagsForResource",
    "eks:ListClusters", "eks:DescribeCluster", "eks:ListNodegroups", "eks:DescribeNodegroup",
    "eks:DescribeUpdate", "eks:ListUpdates",
]


# ---- G batches (buldoz-aws docs/plan/aws-coverage.md § G1, buldoz-aws#39): the types Cloud
# Control cannot provision, native mappings only (runner_native_policy). Each list is the
# provider's derived permissions for the type (the G1 branch's generated allows, checked
# 12-23), minus what the ceiling denies anyway; the comments say what was left out and why.

# AWS::IAM::User, AccessKey, UserToGroupAddition (and the users the others need), under the
# test path with the prefix (user/buldoz-test/*bdzt*). Every user carries the ceiling as
# boundary (TestUsersBounded, and the ceiling's EveryNewRoleAndUserBounded); the ceiling
# keeps keys to those users and denies every call a user signs (TestUsersNeverAct). Left
# out: iam:DeleteUserPermissionsBoundary (the ceiling's BoundariesStay; ESCALATION),
# Create/UpdateLoginProfile (passwords: the ceiling's NoUsersNorKeys; ESCALATION).
USERS_UNDER_TEST = [
    "iam:CreateUser", "iam:UpdateUser", "iam:DeleteUser", "iam:TagUser", "iam:UntagUser",
    "iam:PutUserPermissionsBoundary",  # the ceiling's OnlyThisBoundary: the ceiling or nothing
    "iam:AttachUserPolicy", "iam:DetachUserPolicy", "iam:PutUserPolicy", "iam:DeleteUserPolicy",
    "iam:DeleteLoginProfile",  # the mapping's delete, as CloudFormation's (none can exist)
    "iam:CreateAccessKey", "iam:UpdateAccessKey", "iam:DeleteAccessKey",
]
# AWS::IAM::Group and the memberships (UserToGroupAddition, User.Groups), on
# group/buldoz-test/*bdzt*: AddUserToGroup and RemoveUserFromGroup are the group's.
GROUPS_UNDER_TEST = [
    "iam:CreateGroup", "iam:UpdateGroup", "iam:DeleteGroup", "iam:AttachGroupPolicy", "iam:DetachGroupPolicy",
    "iam:PutGroupPolicy", "iam:DeleteGroupPolicy", "iam:AddUserToGroup", "iam:RemoveUserFromGroup",
]
# Granted under the test path only (UsersUnderTest, GroupsUnderTest), denied anywhere else
# (NoUserWritesElsewhere): what gives a user or group permissions, or a user a key. These
# were ESCALATION (denied everywhere) until G1.
USER_WRITES = [
    "iam:CreateUser", "iam:CreateAccessKey", "iam:AttachUserPolicy", "iam:PutUserPolicy",
    "iam:AttachGroupPolicy", "iam:PutGroupPolicy", "iam:AddUserToGroup",
]
# AWS::SES::ReceiptRuleSet and ReceiptRule: SES receipt rules have no resource-level
# permissions (resource *), so the region bounds them. Left out: ses:SetActiveReceiptRuleSet
# (an active set routes the account's incoming mail, and cannot be deleted: the samples
# never activate one; aws-nuke keeps an active set too).
RECEIPT_RULES_UNDER_TEST = [
    "ses:CreateReceiptRuleSet", "ses:DeleteReceiptRuleSet", "ses:CreateReceiptRule", "ses:UpdateReceiptRule",
    "ses:DeleteReceiptRule", "ses:SetReceiptRulePosition",
]
# AWS::EC2::NetworkAcl and NetworkAclEntry, on the region's network ACLs (generated ids, like
# the rest of EC2; CreateNetworkAcl also checks the VPC). Tags on network ACLs only: the
# create's own (ec2:CreateAction CreateNetworkAcl) and the updates' (Tags is the one
# in-place property). Under runner_allows = "generated" both this and Ec2UnderTest's
# CreateTags on * go: the snapshot tags network ACLs on network-acl/* (CreateAction included).
NETWORK_ACLS_UNDER_TEST = [
    "ec2:CreateNetworkAcl", "ec2:DeleteNetworkAcl", "ec2:CreateNetworkAclEntry", "ec2:ReplaceNetworkAclEntry",
    "ec2:DeleteNetworkAclEntry", "ec2:CreateTags", "ec2:DeleteTags",
]
# AWS::DocDB::DBCluster (DocumentDB is the rds:* namespace) on prefixed cluster names. The
# cluster's own reads are EdgeRead's rds:Describe* and rds:ListTagsForResource. Left out:
# snapshots, restores and global clusters (unserved), kms grants (no StorageEncrypted in the
# sample: the ceiling's GrantsOnlyThroughLambda would refuse a grant via rds), and
# iam:CreateServiceLinkedRole (AWSServiceRoleForRDS is made by the owner once: README).
DOCDB_CLUSTERS_UNDER_TEST = [
    "rds:CreateDBCluster", "rds:ModifyDBCluster", "rds:DeleteDBCluster", "rds:AddTagsToResource",
    "rds:RemoveTagsFromResource",
]
# CreateDBCluster also checks the subnet group and the cluster parameter group: the samples
# use the defaults (the default VPC's subnet group "default", default.docdb*);
# ModifyDBCluster checks the parameter group too.
DOCDB_DEFAULT_GROUPS = ["rds:CreateDBCluster", "rds:ModifyDBCluster"]
# Reads of the G1 types: a list reads every object of its type (READS' rule), and the
# janitor's aws-nuke listers (resources/iam-user*.go, iam-group*.go, ses-receiptrulesets.go,
# v3.69.1) read every user and group, and the active rule set.
NATIVE_READS = [
    "iam:ListUsers", "iam:GetUser", "iam:ListUserTags", "iam:ListAccessKeys", "iam:ListGroupsForUser",
    "iam:ListUserPolicies", "iam:GetUserPolicy", "iam:ListAttachedUserPolicies", "iam:ListGroups", "iam:GetGroup",
    "iam:ListGroupPolicies", "iam:GetGroupPolicy", "iam:ListAttachedGroupPolicies",
    "ses:ListReceiptRuleSets", "ses:DescribeReceiptRuleSet", "ses:DescribeReceiptRule",
    "ses:DescribeActiveReceiptRuleSet",
]

# Address transfers (ec2:AcceptAddressTransfer: the EIP mapping's create when TransferAddress
# is set; EnableAddressTransfer: offering one to another account) are never under test: the
# generated documents grant the mapping's AcceptAddressTransfer with AllocateAddress, this
# kept deny (runner_net_policy NoAddressTransfers) takes it back in both modes.
ADDRESS_TRANSFERS = ["ec2:AcceptAddressTransfer", "ec2:EnableAddressTransfer"]

# ---- M7.5: which hand-written Allow statements the generated documents replace. Under
# `runner_allows = "generated"` (buldoz.toml; main.py) these are dropped from the documents
# below (main.py strips every runner document; runner_svc/edge_policy have none) and
# aws/generated-allows.json is attached instead; every Deny and every other Allow stays
# hand-written: the infra statements (GitHubApp, OwnLogs, OwnBuilds), the lists the janitor
# shares (Read, InfraRead, NativeRead), CloudControl (the generic tier answers resource-any:
# generated.py says why it is not generated), RolesUnderTest (the janitor's
# iam:ListInstanceProfilesForRole), TestIamPassRole (Phase A passes roles to services no
# native type serves yet) and the Phase A types not native yet (runner_net_policy's
# instances, NAT, Auto Scaling, ELBv2; runner_svc/edge_policy). Batches A1 (buldoz-aws#37)
# and G1 (#39) are native, so their statements are generated too, from a snapshot that
# includes both (README § Generated runner allows). The diff test
# (nightly/tests/test_generated_allows.py) pins both directions, action by action.
GENERATED_COVERS = frozenset({
    "ListedBucketsRead", "Ec2UnderTest", "KeysUnderTest", "TopicsUnderTest", "QueuesUnderTest",
    "BucketsUnderTest",  # runner_policy
    "LogGroupsUnderTest", "SecretsUnderTest", "ProjectsUnderTest", "SchedulesUnderTest", "BudgetsUnderTest",
    "LambdaRead", "FunctionsUnderTest", "FunctionPermissionsForServices", "MappingsUnderTest", "MappingTags",
    "TestIamRolePolicies", "TestIamPolicies",  # runner_infra_policy
    "Ec2NetworkingUnderTest",  # runner_net_policy: batch A1
    "UsersUnderTest", "GroupsUnderTest", "ReceiptRulesUnderTest", "NetworkAclsUnderTest", "NetworkAclVpcs",
    "DocDbClustersUnderTest", "DocDbDefaultGroups",  # runner_native_policy: batch G1
})


def without_generated(document: dict[str, Any]) -> dict[str, Any]:
    """The document under ``runner_allows = "generated"``: the Allow statements
    the generated documents cover dropped, everything else untouched."""
    return {**document, "Statement": [s for s in document["Statement"] if s["Sid"] not in GENERATED_COVERS]}


def _in_region(region: str) -> dict[str, Any]:
    return {"StringEquals": {"aws:RequestedRegion": region}}


def runner_policy(*, account: str, region: str, secret_arn: str, log_group: str,
                  ceiling_arn: str) -> dict[str, Any]:
    role = f"arn:aws:iam::{account}:role{ROLE_PATH}*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Read", "Effect": "Allow", "Resource": "*", "Action": READS},
            {"Sid": "ListedBucketsRead", "Effect": "Allow", "Action": BUCKET_READS, "Resource": "arn:aws:s3:::*"},
            {"Sid": "Ec2UnderTest", "Effect": "Allow", "Resource": "*", "Action": EC2_TYPES_UNDER_TEST,
             "Condition": _in_region(region)},
            {"Sid": "CloudControl", "Effect": "Allow", "Resource": "*", "Action": CLOUD_CONTROL,
             "Condition": _in_region(region)},
            {"Sid": "KeysUnderTest", "Effect": "Allow", "Resource": "*", "Action": KEYS_UNDER_TEST,
             "Condition": _in_region(region)},
            {"Sid": "TopicsUnderTest", "Effect": "Allow", "Action": TOPICS_UNDER_TEST,
             "Resource": f"arn:aws:sns:{region}:{account}:*{PREFIX}*"},
            {"Sid": "QueuesUnderTest", "Effect": "Allow", "Action": "sqs:*",
             "Resource": f"arn:aws:sqs:{region}:{account}:*{PREFIX}*"},
            {"Sid": "BucketsUnderTest", "Effect": "Allow", "Action": "s3:*",
             "Resource": [f"arn:aws:s3:::*{PREFIX}*", f"arn:aws:s3:::*{PREFIX}*/*"]},
            {"Sid": "RolesUnderTest", "Effect": "Allow", "Action": TEST_ROLE_ACTIONS, "Resource": role},
            {"Sid": "GitHubApp", "Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
             "Resource": secret_arn},  # the bootstrap's output, random suffix included
            {"Sid": "OwnLogs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{region}:{account}:log-group:{log_group}:*"},
            {"Sid": "OwnBuilds", "Effect": "Allow", "Action": OWN_BUILDS,
             "Resource": f"arn:aws:codebuild:{region}:{account}:project/{NIGHTLY_PROJECT}"},
            {"Sid": "NoEscalation", "Effect": "Deny", "Resource": "*", "Action": ESCALATION},
            # repeats the ceiling's EveryNewRoleAndUserBounded (conformance: BULDOZ_TEST_ROLE_BOUNDARY)
            {"Sid": "TestRolesBounded", "Effect": "Deny", "Resource": "*", "Action": "iam:CreateRole",
             "Condition": {"StringNotEquals": {"iam:PermissionsBoundary": ceiling_arn}}},
            {"Sid": "NoBucketExposure", "Effect": "Deny", "Resource": "*",
             "Action": ["s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl", "s3:PutAccountPublicAccessBlock",
                        "s3:DeletePublicAccessBlock"]},
            # reads stay open: listing roles (observe, rebuild, the sweep) reads every one
            {"Sid": "HandsOffTheInfrastructure", "Effect": "Deny", "NotAction": ["iam:Get*", "iam:List*"],
             "Resource": [f"arn:aws:iam::{account}:role{ROLE_PATH}{INFRA}-*",
                          f"arn:aws:iam::{account}:policy{ROLE_PATH}{INFRA}-*"]},
        ],
    }


def runner_infra_policy(*, account: str, region: str) -> dict[str, Any]:
    """The runner's second document: the M4 infrastructure types and the managed
    policies, attachments and role passing they need, under the test path only."""
    role = f"arn:aws:iam::{account}:role{ROLE_PATH}*"
    policy = f"arn:aws:iam::{account}:policy{ROLE_PATH}*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "InfraRead", "Effect": "Allow", "Resource": "*", "Action": INFRA_READS},
            {"Sid": "LogGroupsUnderTest", "Effect": "Allow", "Action": LOG_GROUPS_UNDER_TEST,
             "Resource": f"arn:aws:logs:{region}:{account}:log-group:*{PREFIX}*"},
            {"Sid": "SecretsUnderTest", "Effect": "Allow", "Action": SECRETS_UNDER_TEST,
             "Resource": f"arn:aws:secretsmanager:{region}:{account}:secret:*{PREFIX}*"},
            {"Sid": "ProjectsUnderTest", "Effect": "Allow", "Action": PROJECTS_UNDER_TEST,
             "Resource": f"arn:aws:codebuild:{region}:{account}:project/*{PREFIX}*"},
            {"Sid": "SchedulesUnderTest", "Effect": "Allow", "Action": SCHEDULES_UNDER_TEST,
             "Resource": f"arn:aws:scheduler:{region}:{account}:schedule/default/*{PREFIX}*"},
            {"Sid": "BudgetsUnderTest", "Effect": "Allow", "Action": BUDGETS_UNDER_TEST,
             "Resource": f"arn:aws:budgets::{account}:budget/*{PREFIX}*"},
            {"Sid": "LambdaRead", "Effect": "Allow", "Resource": "*", "Action": LAMBDA_READS},
            {"Sid": "FunctionsUnderTest", "Effect": "Allow", "Action": FUNCTIONS_UNDER_TEST,
             "Resource": f"arn:aws:lambda:{region}:{account}:function:*{PREFIX}*"},
            {"Sid": "FunctionPermissionsForServices", "Effect": "Allow", "Action": "lambda:AddPermission",
             "Resource": f"arn:aws:lambda:{region}:{account}:function:*{PREFIX}*",
             "Condition": {"StringLike": {"lambda:Principal": "*.amazonaws.com"}}},
            {"Sid": "MappingsUnderTest", "Effect": "Allow", "Resource": "*", "Action": MAPPINGS_UNDER_TEST,
             "Condition": {"ArnLike": {"lambda:FunctionArn": f"arn:aws:lambda:{region}:{account}:function:*{PREFIX}*"}}},
            {"Sid": "MappingTags", "Effect": "Allow", "Action": MAPPING_TAGS,
             "Resource": f"arn:aws:lambda:{region}:{account}:event-source-mapping:*"},
            {"Sid": "TestIamRolePolicies", "Effect": "Allow", "Action": TEST_ROLE_POLICY_ACTIONS, "Resource": role},
            {"Sid": "TestIamPolicies", "Effect": "Allow", "Action": TEST_POLICY_ACTIONS, "Resource": policy},
            {"Sid": "TestIamPassRole", "Effect": "Allow", "Action": "iam:PassRole", "Resource": role,
             "Condition": {"StringEquals": {"iam:PassedToService": PASSED_TO}}},
            {"Sid": "NoIamWritesElsewhere", "Effect": "Deny", "Action": TEST_PATH_ONLY, "NotResource": [role, policy]},
            # a test role, user or group gets the tests' own policies only (not AdministratorAccess)
            {"Sid": "AttachTestPoliciesOnly", "Effect": "Deny", "Resource": "*",
             "Action": ["iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:AttachUserPolicy",
                        "iam:DetachUserPolicy", "iam:AttachGroupPolicy", "iam:DetachGroupPolicy"],
             "Condition": {"ArnNotLike": {"iam:PolicyARN": policy}}},
            # nor test-infra's (the runner's own document on a role it may pass)
            {"Sid": "AttachNoInfrastructurePolicy", "Effect": "Deny", "Resource": "*",
             "Action": "iam:AttachRolePolicy",
             "Condition": {"ArnLike": {"iam:PolicyARN": f"arn:aws:iam::{account}:policy{ROLE_PATH}{INFRA}-*"}}},
        ],
    }


def runner_net_policy(*, account: str, region: str) -> dict[str, Any]:
    """The runner's third document, Phase A's EC2 networking and compute (A1), NAT,
    Auto Scaling and ELBv2 (A5): EC2 objects bounded by the region (generated ids,
    like Ec2UnderTest), the rest by names carrying the prefix. A1's statement
    (Ec2NetworkingUnderTest) goes under ``runner_allows = "generated"``; the deny of
    address transfers stays in both modes."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "NetRead", "Effect": "Allow", "Resource": "*", "Action": NET_READS},
            {"Sid": "Ec2NetworkingUnderTest", "Effect": "Allow", "Resource": "*",
             "Action": EC2_NETWORKING_UNDER_TEST, "Condition": _in_region(region)},
            {"Sid": "Ec2InstancesUnderTest", "Effect": "Allow", "Resource": "*",
             "Action": EC2_INSTANCES_UNDER_TEST, "Condition": _in_region(region)},
            {"Sid": "NatGatewaysUnderTest", "Effect": "Allow", "Resource": "*",
             "Action": NAT_GATEWAYS_UNDER_TEST, "Condition": _in_region(region)},
            {"Sid": "AutoScalingUnderTest", "Effect": "Allow", "Action": AUTO_SCALING_UNDER_TEST,
             "Resource": f"arn:aws:autoscaling:{region}:{account}:autoScalingGroup:*:autoScalingGroupName/*{PREFIX}*"},
            {"Sid": "ElbUnderTest", "Effect": "Allow", "Action": ELB_UNDER_TEST,
             "Resource": f"arn:aws:elasticloadbalancing:{region}:{account}:*{PREFIX}*"},
            {"Sid": "NoAddressTransfers", "Effect": "Deny", "Resource": "*", "Action": ADDRESS_TRANSFERS},
        ],
    }


def runner_svc_policy(*, account: str, region: str) -> dict[str, Any]:
    """The runner's fourth document, Phase A's A2 and A3 services (IAM instance
    profiles and OIDC providers, KMS aliases, SSM parameters, SNS subscriptions,
    Events rules, CloudWatch alarms, ECR, DynamoDB, ECS, API Gateway v1+v2), on
    names carrying the prefix (IAM: the test path) where the service has one."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "SvcRead", "Effect": "Allow", "Resource": "*", "Action": SVC_READS},
            {"Sid": "InstanceProfilesUnderTest", "Effect": "Allow", "Action": INSTANCE_PROFILES_UNDER_TEST,
             "Resource": f"arn:aws:iam::{account}:instance-profile{ROLE_PATH}*"},
            {"Sid": "OidcProvidersUnderTest", "Effect": "Allow", "Action": OIDC_PROVIDERS_UNDER_TEST,
             "Resource": f"arn:aws:iam::{account}:oidc-provider/*{PREFIX}*"},
            {"Sid": "AliasesUnderTest", "Effect": "Allow", "Action": ALIASES_UNDER_TEST,
             "Resource": [f"arn:aws:kms:{region}:{account}:alias/*{PREFIX}*",
                          f"arn:aws:kms:{region}:{account}:key/*"]},  # keys have no name: the alias's target
            {"Sid": "ParametersUnderTest", "Effect": "Allow", "Action": PARAMETERS_UNDER_TEST,
             "Resource": f"arn:aws:ssm:{region}:{account}:parameter/*{PREFIX}*"},
            {"Sid": "SubscriptionsUnderTest", "Effect": "Allow", "Action": SUBSCRIPTIONS_UNDER_TEST,
             "Resource": f"arn:aws:sns:{region}:{account}:*{PREFIX}*"},
            {"Sid": "RulesUnderTest", "Effect": "Allow", "Action": EVENTS_RULES_UNDER_TEST,
             "Resource": f"arn:aws:events:{region}:{account}:rule/*{PREFIX}*"},
            {"Sid": "AlarmsUnderTest", "Effect": "Allow", "Action": ALARMS_UNDER_TEST,
             "Resource": f"arn:aws:cloudwatch:{region}:{account}:alarm:*{PREFIX}*"},
            {"Sid": "RepositoriesUnderTest", "Effect": "Allow", "Action": ECR_UNDER_TEST,
             "Resource": f"arn:aws:ecr:{region}:{account}:repository/*{PREFIX}*"},
            {"Sid": "TablesUnderTest", "Effect": "Allow", "Action": DYNAMODB_UNDER_TEST,
             "Resource": f"arn:aws:dynamodb:{region}:{account}:table/*{PREFIX}*"},
            {"Sid": "EcsUnderTest", "Effect": "Allow", "Action": ECS_UNDER_TEST,
             "Resource": f"arn:aws:ecs:{region}:{account}:*{PREFIX}*"},
            {"Sid": "EcsTaskDefinitionLifecycle", "Effect": "Allow", "Resource": "*", "Action": ECS_LIFECYCLE,
             "Condition": _in_region(region)},
            # API ids are generated and the ARNs carry no account id: the paths are the scope
            {"Sid": "ApisUnderTest", "Effect": "Allow", "Action": APIGATEWAY_VERBS,
             "Resource": [f"arn:aws:apigateway:{region}::/restapis*", f"arn:aws:apigateway:{region}::/apis*",
                          f"arn:aws:apigateway:{region}::/tags/*"]},
        ],
    }


def runner_edge_policy(*, account: str, region: str) -> dict[str, Any]:
    """The runner's fifth document, Phase A's A4 and A5 managed services (Route 53,
    ACM, CloudFront, Cognito, RDS, EKS): names where the ARN has one (RDS, EKS),
    the account's generated-id ARNs otherwise, the creates by region (or pinned by
    the test, for the two global services: GLOBAL_CREATES)."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "EdgeRead", "Effect": "Allow", "Resource": "*", "Action": EDGE_READS},
            {"Sid": "RegionalCreates", "Effect": "Allow", "Resource": "*", "Action": REGIONAL_CREATES,
             "Condition": _in_region(region)},
            {"Sid": "GlobalCreates", "Effect": "Allow", "Resource": "*", "Action": GLOBAL_CREATES},
            {"Sid": "ZonesUnderTest", "Effect": "Allow", "Action": ZONES_UNDER_TEST,
             "Resource": ["arn:aws:route53:::hostedzone/*", "arn:aws:route53:::change/*"]},
            {"Sid": "CertificatesUnderTest", "Effect": "Allow", "Action": CERTIFICATES_UNDER_TEST,
             "Resource": f"arn:aws:acm:{region}:{account}:certificate/*"},
            {"Sid": "CloudFrontUnderTest", "Effect": "Allow", "Action": CLOUDFRONT_UNDER_TEST,
             "Resource": [f"arn:aws:cloudfront::{account}:distribution/*",
                          f"arn:aws:cloudfront::{account}:origin-access-control/*"]},
            {"Sid": "CognitoUnderTest", "Effect": "Allow", "Action": COGNITO_UNDER_TEST,
             "Resource": f"arn:aws:cognito-idp:{region}:{account}:userpool/*"},
            {"Sid": "RdsUnderTest", "Effect": "Allow", "Action": RDS_UNDER_TEST,
             "Resource": [f"arn:aws:rds:{region}:{account}:db:*{PREFIX}*",
                          f"arn:aws:rds:{region}:{account}:subgrp:*{PREFIX}*",
                          # CreateDBInstance also checks the (default) parameter and option groups
                          f"arn:aws:rds:{region}:{account}:pg:default*",
                          f"arn:aws:rds:{region}:{account}:og:default*"]},
            {"Sid": "EksUnderTest", "Effect": "Allow", "Action": EKS_UNDER_TEST,
             "Resource": f"arn:aws:eks:{region}:{account}:*{PREFIX}*"},
        ],
    }


def runner_native_policy(*, account: str, region: str, ceiling_arn: str) -> dict[str, Any]:
    """The runner's sixth document, the G batches (G1: IAM users, keys and groups, SES
    receipt rules, EC2 network ACLs, DocumentDB clusters): IAM under the test path with
    the prefix, DocumentDB by prefixed names, network ACLs and SES by the region. Under
    ``runner_allows = "generated"`` the G1 allows go (GENERATED_COVERS: the snapshot
    generates them); NativeRead (the janitor's listers) and the two denies stay."""
    user = f"arn:aws:iam::{account}:user{ROLE_PATH}"
    group = f"arn:aws:iam::{account}:group{ROLE_PATH}"
    rds = f"arn:aws:rds:{region}:{account}"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "NativeRead", "Effect": "Allow", "Resource": "*", "Action": NATIVE_READS},
            {"Sid": "UsersUnderTest", "Effect": "Allow", "Action": USERS_UNDER_TEST,
             "Resource": f"{user}*{PREFIX}*"},
            {"Sid": "GroupsUnderTest", "Effect": "Allow", "Action": GROUPS_UNDER_TEST,
             "Resource": f"{group}*{PREFIX}*"},
            {"Sid": "ReceiptRulesUnderTest", "Effect": "Allow", "Resource": "*", "Action": RECEIPT_RULES_UNDER_TEST,
             "Condition": _in_region(region)},
            {"Sid": "NetworkAclsUnderTest", "Effect": "Allow", "Action": NETWORK_ACLS_UNDER_TEST,
             "Resource": f"arn:aws:ec2:{region}:{account}:network-acl/*"},
            {"Sid": "NetworkAclVpcs", "Effect": "Allow", "Action": "ec2:CreateNetworkAcl",  # also checks the VPC
             "Resource": f"arn:aws:ec2:{region}:{account}:vpc/*"},
            {"Sid": "DocDbClustersUnderTest", "Effect": "Allow", "Action": DOCDB_CLUSTERS_UNDER_TEST,
             "Resource": f"{rds}:cluster:*{PREFIX}*"},
            {"Sid": "DocDbDefaultGroups", "Effect": "Allow", "Action": DOCDB_DEFAULT_GROUPS,
             "Resource": [f"{rds}:subgrp:default", f"{rds}:cluster-pg:default*"]},
            # users, keys and group permissions under the test path only (were ESCALATION)
            {"Sid": "NoUserWritesElsewhere", "Effect": "Deny", "Action": USER_WRITES,
             "NotResource": [f"{user}*", f"{group}*"]},
            # repeats the ceiling's EveryNewRoleAndUserBounded, as TestRolesBounded does
            {"Sid": "TestUsersBounded", "Effect": "Deny", "Resource": "*", "Action": "iam:CreateUser",
             "Condition": {"StringNotEquals": {"iam:PermissionsBoundary": ceiling_arn}}},
        ],
    }


def scheduler_policy(*, account: str, region: str) -> dict[str, Any]:
    """The nightly schedule's role: start the bootstrap's deploy job, nothing else."""
    return {"Version": "2012-10-17",
            "Statement": [{"Sid": "StartTheDeploy", "Effect": "Allow", "Action": "codebuild:StartBuild",
                           "Resource": f"arn:aws:codebuild:{region}:{account}:project/{DEPLOY_PROJECT}"}]}


def trust(service: str, account: str, source_arn: str | None = None) -> dict[str, Any]:
    """Trust policy for an AWS service, limited to calls on behalf of this
    account, and of one resource when ``source_arn`` is given (confused-deputy
    guard)."""
    condition = {"aws:SourceAccount": account, **({"aws:SourceArn": source_arn} if source_arn else {})}
    return {"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": service},
                           "Condition": {"StringEquals": condition}}]}

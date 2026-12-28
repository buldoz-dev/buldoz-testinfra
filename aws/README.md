# AWS test infrastructure

The nightly run of buldoz-aws's `conformance/aws` on real AWS, in the
standalone test account. Design, trust chain, costs, the findings of each
night: buldoz-aws [docs/plan/m4-real-aws.md](https://github.com/buldoz-dev/buldoz-aws/blob/main/docs/plan/m4-real-aws.md).

Moved here from `buldoz-aws/test-infra/` on 12-19 (history kept); the move
itself, for the account owner: [MIGRATION.md](MIGRATION.md). The suite stays in
buldoz-aws: each night checks out **both** repositories, runs the tests from
buldoz-aws and the sweep, janitor and report from here, all in buldoz-aws's
environment (`uv run` from its checkout). What is not AWS-specific (GitHub
App reporting, verdict, skip-if-unchanged, deploy runner, nuke wrapper, owner
sweep) is in [`../shared`](../shared).

Two layers:

| Path | What | Changed by |
|---|---|---|
| `bootstrap.cfn.yaml` | CloudFormation stack `buldoz-bootstrap`: state bucket, **ceiling** (permissions boundary), read-only role `buldoz-bootstrap-reader`, deploy role + CodeBuild project `buldoz-bootstrap-deploy` + its log group, the GitHub App secret (empty), the batch starter `buldoz-bootstrap-batch-starter` + its GitHub OIDC provider (§ 5b), the budget: only what the automation must not change itself | the account owner, by hand, rarely |
| `main.py`, `policies.py`, `buldoz.toml` | Buldoz stack `test-infra`: runner role (bounded by the ceiling) + policy, CodeBuild project `buldoz-nightly-aws` + log group, the nightly schedule `buldoz-nightly-deploy` + its role (the only one the ceiling lets start the deploy); the registry bundle is buldoz-aws's (`buldoz.toml`: `../../buldoz-aws`, a sibling checkout) | a merge to `main`; applied every night by the deploy job |
| `deploy/buildspec.yml` | the deploy job: token → checkout → `deploy.py` (embedded in the template: a test keeps them equal) | with the template |
| `deploy/deploy.py` | init the store (first run) → plan → refuse deletes/replaces → apply → GitHub status → start the nightly | a merge to `main` |
| `nightly/buildspec.yml` | the nightly job: token → checkout → sweep (earlier runs' leftovers) → tests → leftovers listing (this run's) → janitor → report | a merge to `main` |
| `nightly/sweep.py`, `nightly/report.py` | cleanup by ownership tags (before the tests), listing of what the tests left (after them); status `nightly-aws` + one issue per failure streak | a merge to `main` |
| `nightly/janitor.py`, `nightly/aws-nuke.toml` | the janitor: aws-nuke (pinned version + SHA-256) removes what the tests and the sweep left, but the allowlist (plan § Cleanup layers) | a merge to `main` |

Every night: the schedule `buldoz-nightly-deploy` (02:30 Europe/Paris, set
in `buldoz.toml` as `schedule` / `schedule_timezone`) starts
`buldoz-bootstrap-deploy`, which applies `test-infra` from this repository's
`main` (in the environment of buldoz-aws `main`) and, if that worked, starts
`buldoz-nightly-aws` on the same two commits (`PROVIDER_REF`, `TESTINFRA_REF`),
unless both already have a green `nightly-aws` status less than 7 days old
(nothing moved on either `main`: the night only re-applies `test-infra`, and
the deploy status says `nightly skipped: already green …`). The schedule belongs
to `test-infra`, so the very first deploy is started by hand (§ 5).

The owner signs in as **root** (no SSO, no IAM user), so everything below is
done in the AWS console; nothing needs credentials on the laptop, nor
CloudShell.

**Region:** the account is an AWS *project* account, which has one assigned
region: **eu-north-1, Europe (Stockholm)** for a European address; other
regions need "advanced features", which we don't use (the project's region
lock is one more guard). Nothing in the template names a region: the stack,
the ceiling and the jobs follow the region you create it in. The console
links below are pinned to eu-north-1; if one opens elsewhere, switch with the
region selector in the top bar (IAM and Budgets are global).

## 1. Root hygiene (once)

1. [Security credentials](https://us-east-1.console.aws.amazon.com/iam/home#/security_credentials):
   *Multi-factor authentication (MFA)* → *Assign MFA device* (a passkey or an
   authenticator app). Keep a second device or the recovery path at hand.
2. Same page, *Access keys*: there must be none. Delete any you find; never
   create one: the automation runs on roles, nothing needs a root key.
3. [S3 → Block Public Access settings for this account](https://s3.console.aws.amazon.com/s3/settings?region=eu-north-1):
   *Edit* → tick *Block all public access* → *Save changes* → type `confirm`.
4. Sign in as root only to update the bootstrap stack (rare) or start a build
   by hand.

## 2. Create the bootstrap stack (once; updates the same way)

From your local buldoz-testinfra checkout:

1. Open [CloudFormation → Create stack (eu-north-1)](https://eu-north-1.console.aws.amazon.com/cloudformation/home?region=eu-north-1#/stacks/create).
2. *Prepare template*: **Choose an existing template**; *Template source*:
   **Upload a template file** → *Choose file* → `aws/bootstrap.cfn.yaml`
   → *Next*. (The console keeps the uploaded file in a private
   `cf-templates-…` bucket it creates.)
3. *Specify stack details*: stack name **`buldoz-bootstrap`**. Parameters:
   - *GitHubOwner* `buldoz-dev`, *TestInfraRepo* `buldoz-testinfra`,
     *ProviderRepo* `buldoz-aws`, *EngineRepo* `buldoz`, *PythonRepo*
     `buldoz-python`: keep;
   - *BuildArch*: `arm` in eu-north-1 ($0.00365 a build minute there, x86
     $0.005); `x86` exists in every region.

   → *Next*.
4. *Configure stack options*: leave tags and permissions empty (the stack
   runs as you). Under *Stack creation options* (or *Termination protection*),
   choose **Activate** termination protection. → *Next*.
5. *Review*: at the bottom, tick **"I acknowledge that AWS CloudFormation
   might create IAM resources with custom names."** → *Submit*.
6. Wait for `CREATE_COMPLETE` (about a minute). The **Outputs** tab lists
   `StateBucket`, `StoreUrl`, `CeilingArn`, `DeployProject`,
   `GitHubAppSecretName`, `GitHubAppSecretArn`. You need none of them by hand:
   the deploy project already carries them.

If termination protection was not set at creation:
[stacks](https://eu-north-1.console.aws.amazon.com/cloudformation/home?region=eu-north-1#/stacks)
→ select `buldoz-bootstrap` → *Stack actions* → *Edit termination
protection* → *Activate*.

**Updating** (a new template version; a change set first, as in
[MIGRATION.md](MIGRATION.md), shows what CloudFormation will do): same list → select `buldoz-bootstrap`
→ *Update* → *Replace existing template* → *Upload a template file* → the
new file → *Next* through the pages (parameters keep their values) → tick the
IAM acknowledgement → *Submit*. The state bucket and the secret's value
survive updates (the bucket is `Retain`; the template never holds the value).

Alternative, with credentials of the account at hand (not the owner's path):

```sh
aws cloudformation deploy --region eu-north-1 --stack-name buldoz-bootstrap \
  --template-file aws/bootstrap.cfn.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides BuildArch=arm
aws cloudformation update-termination-protection --region eu-north-1 \
  --stack-name buldoz-bootstrap --enable-termination-protection
```

## 2b. Cost budget (once, by hand)

`AWS::Budgets::Budget` is not a CloudFormation type in every region
(eu-north-1 refuses it), so the budget is made in the console; Budgets is
global.

1. Open [Billing and Cost Management → Budgets](https://us-east-1.console.aws.amazon.com/costmanagement/home#/budgets)
   → **Create budget**.
2. **Use a template (simplified)** → **Monthly cost budget**.
3. *Budget name* **`buldoz-bootstrap-cost`** (the prefix puts it out of the
   automation's reach: the ceiling and the deploy role deny every write on
   `budget/buldoz-bootstrap-*`); *Budgeted amount* `20` (proposal);
   *Email recipients*: your alert address.
4. **Create budget**. It mails at 85 % and 100 % of the month's actual spend
   and at 100 % forecast (the template's thresholds).

## 2c. Read-only access for your tools (once)

Root signs in with `aws login` (AWS CLI ≥ 2.32; root needs no extra
permission) only to obtain a session; the tools then work through the role
`buldoz-bootstrap-reader` (`ReadOnlyAccess`, secret values denied; output
`ReaderRoleArn`), so they can read but change nothing. No IAM user, no access
key, nothing long-lived on disk (project accounts don't offer IAM users a
console sign-in anyway).

1. `~/.aws/config`:

   ```ini
   [profile buldoz-root]
   region = eu-north-1

   [profile buldoz-test]
   role_arn = arn:aws:iam::<account id>:role/buldoz-bootstrap-reader
   source_profile = buldoz-root
   region = eu-north-1
   ```

2. `aws login --profile buldoz-root`: the browser opens; sign in as root
   (email, password, MFA).
3. Use `--profile buldoz-test` for everything; check with
   `aws sts get-caller-identity --profile buldoz-test` (an
   `assumed-role/buldoz-bootstrap-reader/…` ARN).
4. `aws logout --profile buldoz-root` when done: the root session is the one
   thing on disk that could change the account.

## 3. GitHub App (once)

1. [buldoz-dev → Settings → Developer settings → GitHub Apps → New GitHub App](https://github.com/organizations/buldoz-dev/settings/apps/new):
   - *GitHub App name* `buldoz-ci` (named `buldoz-nightly` until 12-17: a
     rename changes neither its id nor its installation); *Homepage URL*
     `https://github.com/buldoz-dev/buldoz-aws`;
   - *Webhook*: untick **Active**;
   - *Repository permissions*: **Contents: Read-only**, **Commit statuses:
     Read and write**, **Issues: Read and write** (Metadata: Read-only is
     added by GitHub);
   - *Where can this GitHub App be installed?* **Only on this account** →
     *Create GitHub App*.
2. On the App's page: note the **App ID**; at the bottom, *Private keys* →
   *Generate a private key*: a `.pem` file downloads.
3. *Install App* (left menu) → *Install* next to buldoz-dev → **All repositories**
   (Antoine, 12-19) → *Install*. The page you land
   on ends with `/installations/<number>`: that number is the **installation
   id**.

   App permissions apply to every repository of the org; each token the jobs
   mint is narrowed further: contents read on all four for the checkout, statuses
   and issues on buldoz-aws and buldoz-testinfra only for the reports.
4. Optional: [buldoz-aws → Labels → New label](https://github.com/buldoz-dev/buldoz-aws/labels)
   `nightly-aws` (the reports find their issue by title if the label is
   missing).

## 4. Put the App's key in the secret (once; again to rotate)

1. Open [Secrets Manager → `buldoz-bootstrap/github-app` (eu-north-1)](https://eu-north-1.console.aws.amazon.com/secretsmanager/secret?name=buldoz-bootstrap%2Fgithub-app&region=eu-north-1)
   (output `GitHubAppSecretName`).
2. *Overview* → *Secret value* → **Set secret value** (on an existing value:
   *Retrieve secret value* → *Edit*).
3. **Key/value** tab, three rows:

   | Key | Value |
   |---|---|
   | `app_id` | the App ID |
   | `installation_id` | the installation id |
   | `private_key` | the whole content of the `.pem` file, `-----BEGIN` to `END … KEY-----` |

   The field drops the key's line breaks; the jobs rebuild them. → *Save*.
4. Delete the `.pem` file from your computer (and from the trash). A new key
   later: generate it on the App page, replace `private_key` the same way,
   then delete the old key on the App page.

## 5. First deploy (once; by hand later whenever you want)

1. Open [CodeBuild → `buldoz-bootstrap-deploy` (eu-north-1)](https://eu-north-1.console.aws.amazon.com/codesuite/codebuild/projects/buldoz-bootstrap-deploy/history?region=eu-north-1)
   → **Start build** (top right).
2. The first build creates everything in `test-infra` (`applied: 8 create`, including the schedule that starts every later deploy)
   and ends with `nightly started: buldoz-nightly-aws:1`.

A plan that deletes or replaces something is refused (proposal). When that is
intended: *Start build* ▸ **Start build with overrides** → *Environment
variables override* → add `BULDOZ_DEPLOY_ALLOW_DESTRUCTIVE` = `1` → *Start
build*. The runner role is also `protect`-ed: deleting or replacing it needs a
change in `main.py` first.

To run the tests on a commit that is already green (the deploy would skip
them): the same override with `BULDOZ_NIGHTLY_FORCE` = `1`.

## 5b. Batch runs from a pull-request label (once)

A label on a buldoz-aws pull request starts the nightly project on the PR's
head commit (buldoz-aws docs/plan/aws-coverage.md § Decided: a batch's real-AWS
run before merge, no laptop session). The bootstrap holds the AWS side: the
GitHub OIDC provider and the role `buldoz-bootstrap-batch-starter`, whose one
permission is starting (and watching) `buldoz-nightly-aws`; the nightly's
buildspec already takes `PROVIDER_REF` (the PR head) and `PYTEST_ARGS` (the
batch's `-k` shard). The role cannot live in test-infra: the deploy role only
creates ceiling-bounded roles, and the ceiling denies every bounded role
`codebuild:StartBuild` on `buldoz-nightly-*` (`HandsOffTestInfra`).

After the stack update that adds it, in **buldoz-aws** (the workflow itself is
a buldoz-aws pull request, not this repository's):

1. [Settings → Environments → New environment](https://github.com/buldoz-dev/buldoz-aws/settings/environments):
   **`real-aws`**. The role's trust names exactly this environment
   (`repo:buldoz-dev@364908770/buldoz-aws@1501906092:environment:real-aws`: buldoz-aws
   issues GitHub's immutable subject, with numeric ids; template parameter
   `ProviderOidcSubject`); protection rules here
   (e.g. required reviewer) gate every assumption further.
2. An **environment secret** on `real-aws` (the ARN carries the account id,
   and secrets are masked in a public repository's logs) `BATCH_STARTER_ROLE_ARN`
   = the stack's `BatchStarterRoleArn` output, and an Actions variable
   `AWS_TEST_REGION` = the account's region.
3. The label workflow (`labeled` on `real-aws`, environment `real-aws`,
   `permissions: id-token: write`): `aws-actions/configure-aws-credentials`
   with that role, then `aws codebuild start-build --project-name
   buldoz-nightly-aws` with `PROVIDER_REF` = the PR head SHA and the batch's
   `PYTEST_ARGS`.

Trust path, accepted with that decision: whoever gets the workflow to run can
also override the build's buildspec and run code as the runner (capped by the
ceiling; the App key readable), so the workflow must trigger on the label
alone — adding a label needs triage access — and the environment's protection
rules are the second gate. The build reports `nightly-aws` statuses as every
night does.

## 6. What to check

- The deploy build: [history](https://eu-north-1.console.aws.amazon.com/codesuite/codebuild/projects/buldoz-bootstrap-deploy/history?region=eu-north-1)
  → the build → *Build logs*: the plan as `bdz` renders it, then
  `{"ok": true, "summary": "applied: …"}` and `nightly started: …`. The same
  lines in [CloudWatch Logs `/buldoz/buldoz-bootstrap-deploy`](https://eu-north-1.console.aws.amazon.com/cloudwatch/home?region=eu-north-1#logsV2:log-groups/log-group/$252Fbuldoz$252Fbuldoz-bootstrap-deploy).
- The nightly build: [`buldoz-nightly-aws` history](https://eu-north-1.console.aws.amazon.com/codesuite/codebuild/projects/buldoz-nightly-aws/history?region=eu-north-1)
  (logs in `/buldoz/buldoz-nightly`).
- On GitHub, the [commits of buldoz-testinfra main](https://github.com/buldoz-dev/buldoz-testinfra/commits/main):
  the deployed commit carries the status **`deploy-test-infra`** ("test-infra
  applied: …"), then **`nightly-aws`** ("real AWS: N passed, …"); the tested
  [commit of buldoz-aws main](https://github.com/buldoz-dev/buldoz-aws/commits/main)
  carries the same `nightly-aws`. Click the mark next to a commit to see them
  and their log links.
- An open issue in buldoz-aws **"Nightly real-AWS run failing"** (label `nightly-aws`) while
  deploys or nights are red: one per failure streak, a comment per red run,
  closed by the next green night.
- The sweep runs before the tests, for 10 minutes at most (`sweep.py`
  `BEFORE_TESTS_BUDGET`): it destroys what earlier runs left (the stores of
  finished builds), while the build still has time; the tests take ~29 of
  the 45 minutes the builds actually get, and after them it had none. Stacks
  it had no time for show as "left to the next sweep (time budget)" in the
  status and the issue (status `pending`), and the next night's sweep takes
  them. What it destroyed is not reported (those runs reported it); what it
  could not destroy ("left over") turns the night red.
- After the tests, `sweep.py --leftovers` lists this run's markers (no
  rebuild, no destroy: seconds): "tests left N object(s) … for the next
  sweep" in the status (`pending`, not red) and the objects in the issue.
  The janitor may remove them the same night; the next night's sweep
  destroys the rest, and says then if it cannot.
- The janitor stops 5 minutes before the build's timeout, so the report
  always runs; with less than 2 minutes left it is skipped (status
  `pending`), which happens when the sweep spent its 10 minutes.
- The janitor (aws-nuke) runs after the tests: its dry-run list and what it
  removed are in the build log (`janitor dry run: …`, `janitor run: …`);
  the status says `janitor: N removed` and the issue lists them. Its failures
  (an object it could not delete, a refused dry run, a download whose
  checksum differs) turn the night red. It keeps the bootstrap, test-infra,
  the account's own roles, the default VPC and AWS's keys (plan § Cleanup
  layers); anything else of the types under test goes. KMS keys are listed
  on Sundays (UTC) only (`janitor.py` `WEEKLY`: aws-nuke reads every key of
  the account, the hundreds pending deletion included); `--all-types` lists
  them any night.
- A build that fails before its checkout (secret empty or wrong, GitHub
  down) reports nothing on GitHub: it is red in the CodeBuild history only.
- The budget (§ 2b) mails its recipients at 85 % and 100 % of the month's
  spend and at 100 % forecast.

## Changing the infrastructure

- New types under test, wider runner permissions: `policies.py` (and
  `main.py`), merged to this repository's `main`, applied the next night (or
  start a deploy). The tests themselves: buldoz-aws `conformance/aws`.
  When buldoz-aws's mappings or samples move, also regenerate the generated
  allows (below): `cd ../buldoz-aws && uv run python
  ../buldoz-testinfra/aws/generated.py --write`, and review the snapshot's
  diff like a policy change.
  The ceiling caps whatever the runner policy says, and every role the
  runner or the tests create must carry it as boundary (the ceiling refuses
  any other `CreateRole`), so no new role escapes it. A new type under test
  also needs its aws-nuke types in `nightly/janitor.py`
  (`TYPES_BY_STATEMENT`; a test fails otherwise).
- aws-nuke's version: `nightly/aws-nuke.toml` (steps in its header).
- The schedule's time: `schedule` / `schedule_timezone` in `buldoz.toml`,
  merged to `main`.
- The budget: in the console (§ 2b).
- The deploy flow (`deploy/buildspec.yml`), the ceiling, the deploy role:
  `bootstrap.cfn.yaml` (keep `deploy/buildspec.yml`
  embedded verbatim), then a stack update (§ 2).

The ceiling, not the runner's documents, is the limit: a role the tests
create may carry any policy (`PutRolePolicy` of `*`), so what no bounded
role may ever do (touch, pass or assume test-infra's roles, edit its
project or schedule, read the App key, start the deploy) is denied there,
and `deploy/tests/test_escalation.py` plays the known attack paths through
the documents together. A change to either needs that test green.

### Generated runner allows (M7.5)

The native types' allow statements can come from the provider's own declared
permissions instead of the hand-written lists: `aws/generated.py` feeds the
nightly's inputs (every sampled type × every engine operation, names as
`*bdzt*` patterns) to buldoz-aws's M7.4 render and stores the documents in
`aws/generated-allows.json` (reviewed like any policy change).
`nightly/tests/test_generated_allows.py` diffs them against the hand-written
allows action by action and fails on any unexplained difference;
`deploy/tests/test_escalation.py` plays the attack paths under them.

Rollout: `runner_allows = "generated"` in `buldoz.toml` `[config]` (or
`BULDOZ_CONFIG_RUNNER_ALLOWS=generated` as a deploy override for one night) —
the covered hand-written statements (`policies.GENERATED_COVERS`) are dropped
from every runner document and the generated documents attached; every deny,
the infra statements, the janitor's reads and the Phase A types not native yet
stay hand-written either way. Default `generated` since 12-23 (was `hand`); flip back the same way (with `BULDOZ_DEPLOY_ALLOW_DESTRUCTIVE=1`: `hand` deletes the generated documents) if a
generated night turns red. After green nights, a later change removes the
hand-written native-type statements for good (next: buldoz-aws provides
them, with the janitor's types).

The live runner has carried `runner-gen-1`/`-2` since the 12-21 trial, so a
`hand` deploy plans their deletion and the guard refuses it (nights of 12-22
and 12-23). A `generated` deploy keeps them (same names, paths and
descriptions: documents updated in place) and adds `runner-gen-3`/`-4`.

Batches A1 (buldoz-aws#37) and G1 (#39) are covered too: the snapshot is
generated from a buldoz-aws tree holding main and both pull requests (its PR
names the heads), so their real-AWS runs work under `generated` before they
merge. Regenerate it whenever either pull request changes, and once more from
main after both merged (the currency test then passes from a plain buldoz-aws
checkout). The documents: 4 managed policies of at most 6,144 characters
(the largest ~6,020 with the sentinels, ~5,940 deployed), 6 + 4 = 10 on the
runner role (the account's quota: 20).

### G1: ceiling v7 (root change set)

Batch G1 (buldoz-aws#39: IAM users, access keys and groups, SES receipt rules,
EC2 network ACLs, DocumentDB) needs two things the deploy job cannot do itself:

- **The ceiling v7** (`bootstrap.cfn.yaml`): `group/buldoz-test/*` joins
  `IamWritesUnderTestPathOnly`; `iam:CreateAccessKey` moves from
  `NoUsersNorKeys` (everywhere) to `UsersUnderTestPathOnly` (outside
  `user/buldoz-test/*`); `EveryNewRoleBounded` becomes
  `EveryNewRoleAndUserBounded` (`iam:CreateUser` too); new `TestUsersNeverAct`
  denies every call a bounded IAM user signs, so a test user's key is inert.
- **The RDS service-linked role**, once: `AWSServiceRoleForRDS` does not exist
  in the account (read 12-23), and DocumentDB (like RDS) creates it on first
  use with the caller's `iam:CreateServiceLinkedRole`, which the ceiling
  denies (`IamWritesUnderTestPathOnly`).

As root (`P`, `T` as in [MIGRATION.md](MIGRATION.md) § 2):

```sh
aws iam create-service-linked-role "${P[@]}" --aws-service-name rds.amazonaws.com
CS=(--stack-name buldoz-bootstrap --change-set-name g1-ceiling-v7)
aws cloudformation create-change-set "${P[@]}" "${CS[@]}" --template-body "file://$T" \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=GitHubOwner,UsePreviousValue=true ParameterKey=TestInfraRepo,UsePreviousValue=true \
    ParameterKey=ProviderRepo,UsePreviousValue=true ParameterKey=EngineRepo,UsePreviousValue=true \
    ParameterKey=PythonRepo,UsePreviousValue=true ParameterKey=BuildArch,UsePreviousValue=true \
    ParameterKey=ProviderOidcSubject,UsePreviousValue=true
aws cloudformation wait change-set-create-complete "${P[@]}" "${CS[@]}"
aws cloudformation describe-change-set "${P[@]}" "${CS[@]}" --output table \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,ResourceType,Replacement,join(`,`,Scope)]'
aws cloudformation describe-change-set "${P[@]}" "${CS[@]}" --output table \
  --query 'Changes[].ResourceChange.Details[].Target.[Attribute,Name,RequiresRecreation]'
```

Expected: **one row, `Modify | Ceiling | AWS::IAM::ManagedPolicy | False |
Properties`**, detail `Properties | PolicyDocument | Never` (a new default
version of `buldoz-bootstrap-ceiling`, v7; the name and description are
unchanged). Anything else: do not execute, `delete-change-set`. Then
`execute-change-set` and `wait stack-update-complete` as in MIGRATION.md § 2.

The runner's side (`policies.runner_native_policy`, managed policy
`buldoz-nightly-runner-native`: all of G1 under `hand`, the janitor's reads and
the denies under `generated`, where the snapshot grants the rest; the
janitor's G1 types) comes with the next deploy. Either order works (the
runner's statements are dead until the ceiling allows them, the ceiling opens
nothing the runner's own documents still deny); the batch run needs both.

### Optional ceiling change (not applied)

Every night the janitor's aws-nuke logs four `AccessDenied` lines: listing
the policies of the roles `buldoz-bootstrap-deploy` and
`buldoz-bootstrap-reader` (`iam:ListRolePolicies`,
`iam:ListAttachedRolePolicies`), which the ceiling's `HandsOffTheBootstrap`
denies. They are harmless (those roles are kept anyway) and reported as
warnings, not failures (`janitor.py` `BENIGN`). To silence them, let the
ceiling allow those two reads, then update the stack (§ 2):

```diff
                         # AWS::IAM::Role and AWS::IAM::ManagedPolicy reads
                         iam:GetRole, iam:ListRoleTags, iam:GetPolicy, iam:GetPolicyVersion, iam:ListPolicyTags,
-                        iam:ListEntitiesForPolicy,
+                        iam:ListEntitiesForPolicy, iam:ListRolePolicies, iam:ListAttachedRolePolicies,
```

Reads only (the names of the bootstrap roles' policies), never a change.

### External access

The tests' objects must never be opened to another account. The ceiling
denies what IAM can tell apart (`NoSharing`, `FunctionsForServicesOnly`):
bucket policies and ACLs, key policies, grants other than Lambda's own, topic and queue
permissions, layer, snapshot and image sharing, RAM, a function permission
for anything but a service, and any later change of a role's trust
(`iam:UpdateAssumeRolePolicy`; no test changes one). IAM cannot read the
contents of a document given at create time, so these remain possible:

- a role created with a trust policy naming another account;
- a key created with a key policy, a queue or topic created or changed with
  a policy attribute (`SetQueueAttributes`, `SetTopicAttributes`).

Such an object lives until the janitor of the same night or the next night's
sweep removes it. Proposed (not done): an IAM Access Analyzer of the account
(`AWS::AccessAnalyzer::Analyzer`, `Type: ACCOUNT`, free, in the bootstrap),
read by the nightly after the tests (`access-analyzer:ListFindings` in the
runner policy): any `ACTIVE` finding on a resource of the test account turns
the night red, and lists the resource in the report.

## Checks

```sh
uvx cfn-lint aws/bootstrap.cfn.yaml
uv run pytest -q aws                 # template limits, deploy flow, policies, report, sweep, janitor (CI)
# the generated allows' currency against buldoz-aws (regenerate: generated.py --write):
cd ../buldoz-aws && uv run pytest -q ../buldoz-testinfra/aws/nightly/tests/test_generated_allows.py
# On Floci, in buldoz-aws's environment (the engine, the provider, its bundle), from the
# sibling checkouts ../buldoz-aws, ../buldoz, ../buldoz-python:
cd ../buldoz-aws
BULDOZ_TEST_FLOCI_ENDPOINT=http://127.0.0.1:19566 uv run pytest -q ../buldoz-testinfra/aws/nightly/tests/test_sweep.py
# the janitor's aws-nuke dry run (an aws-nuke binary of the pinned version):
BULDOZ_TEST_FLOCI_ENDPOINT=http://127.0.0.1:19566 BULDOZ_TEST_AWS_NUKE=/path/to/aws-nuke \
  uv run pytest -q ../buldoz-testinfra/aws/nightly/tests/test_janitor.py
```

Rehearsal on Floci (CloudFormation there creates every resource but the
budget, which it stubs, and ignores `Rules`): buldoz-aws
[docs/plan/m4-real-aws.md](https://github.com/buldoz-dev/buldoz-aws/blob/main/docs/plan/m4-real-aws.md) § Checks.

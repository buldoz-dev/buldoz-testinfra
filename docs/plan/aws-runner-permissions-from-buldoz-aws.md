# AWS runner permissions and janitor types from buldoz-aws

**Status: design, decided 12-23** (direction and ◆1–◆8: Antoine, 12-23; see
§ Decisions). Builds on M7.5, the generated runner allows
(`aws/generated.py`, [aws/README.md](../../aws/README.md) § Generated runner
allows), which in turn builds on buldoz-aws M7.4 (the provider's declared
permissions, buldoz-aws `docs/plan/m7-aws-permissions.md`).

## Goal

An AWS coverage batch (a buldoz-aws pull request that makes types native) should
need **no buldoz-testinfra pull request**. Each type's runner permissions and
janitor types come from buldoz-aws: they are derived from the mappings'
declared permissions and the conformance samples, and published as a
buldoz-aws artifact at a known commit. testinfra's deploy consumes that
artifact. testinfra keeps what decides how far the runner may reach, plus the
generic machinery:

| Stays in buldoz-testinfra | Comes from buldoz-aws |
|---|---|
| the bootstrap (`bootstrap.cfn.yaml`, root, by hand): **ceiling**, deploy role, state, batch starter, budget | per-type runner allow documents (today's `generated-allows.json`, made there) |
| the kept **denies** (`NoEscalation`, `TestRolesBounded`, `TestUsersBounded`, `NoIamWritesElsewhere`, `NoUserWritesElsewhere`, `AttachTestPoliciesOnly`, `AttachNoInfrastructurePolicy`, `NoBucketExposure`, `NoAddressTransfers`, `HandsOffTheInfrastructure`) | per-type janitor types: aws-nuke resource types, the property carrying the name or path, and their list calls |
| the **escalation test** and the scope gate, run against whatever buldoz-aws provides | the generator itself (moved out of `aws/generated.py`) and its currency test |
| the infra statements (App key, own logs, own builds), the Cloud Control caller statement, the Phase A types not native yet | |
| generic machinery: deploy (plan → guard → apply), nightly, sweep, janitor engine (filters, guard; runs the aws-nuke version buldoz-aws pins, ◆5), report | |

## Today (after buldoz-testinfra#7)

- `aws/generated.py` runs in buldoz-aws's environment. It asks the provider's
  `Permissions` for every sampled type × engine operation, renders the answers,
  and testinfra **checks the result in** (`aws/generated-allows.json`, 4
  managed policies).
- Under `runner_allows = "generated"`, `main.py` drops the covered hand-written
  allows (`policies.GENERATED_COVERS`) and attaches the snapshot.
- `nightly/tests/test_generated_allows.py` diffs the snapshot against the
  hand-written allows. It uses allowlists (`KEPT_BECAUSE`, `NOT_GENERATED`,
  `GENERATED_ONLY`, `WIDER_RESOURCE`).
- `deploy/tests/test_escalation.py` plays the attack paths under the generated
  documents.
- `nightly/janitor.py` `TYPES_BY_STATEMENT` maps hand-written statement ids to
  aws-nuke types. `NAME`/`PATH`/`ROLE_NAME` give each type's scope property.
  A test fails when a write statement has no janitor types.

Each batch therefore costs a testinfra PR: hand-written statements, janitor
types, and a snapshot regenerated from a tree holding the unmerged batch
(#7 did this for A1 and G1).

## The artifact (buldoz-aws)

One JSON file, checked in. Proposal: `conformance/aws/runner-permissions.json`.
It sits next to the samples it derives from, is not shipped in the wheel, and
is written by `uv run python -m conformance.aws.runner_permissions --write`.
The currency test runs in buldoz-aws CI on every PR, so a batch that adds a
type without regenerating the file fails CI. This replaces the
regenerate-from-a-throwaway-tree step.

```json
{
  "//": "generated: conformance/aws/runner_permissions.py --write; do not edit",
  "conventions": {"prefix": "bdzt", "role_path": "/buldoz-test/",
                  "boundary": "arn:aws:iam::111111111111:policy/buldoz-bootstrap-ceiling",
                  "account": "111111111111", "region": "zz-sentinel-1"},
  "meta": {"mappings": "<sha256>", "service_reference": "<sha256>", "samples": "<sha256>"},
  "documents": [{"name": "buldoz-nightly-runner-gen-1", "policy": {...}}],
  "janitor": {
    "AWS::EC2::RouteTable": [{"nuke": "EC2RouteTable", "name": null, "keep_default_vpc": true}],
    "AWS::IAM::User": [{"nuke": "IAMUserAccessKey", "name": "UserName"},
                       {"nuke": "IAMUser", "name": "Name", "path": "Path",
                        "settings": {"IgnorePermissionBoundary": true}}]
  },
  "janitor_reads": ["iam:ListGroups", "ses:DescribeActiveReceiptRuleSet"],
  "warnings": [{"code": "split", "message": "..."}]
}
```

- **documents**: today's generator unchanged: samples × the contract kit's
  operations, names as `*bdzt*` patterns, phases folded, `scope_tags=False`,
  no marker guard (`aws/generated.py`'s docstring explains why). It moves
  with its docstring.
- **janitor**: declared per sampled type in its samples file (new key
  `janitor:`, test data like the rest of the sample, never shipped), for the
  aws-nuke version buldoz-aws pins (◆5: the pin moves to buldoz-aws). A buldoz-aws test fails when a sampled
  type has no `janitor:` entry and no `janitor_untested: <reason>` (types whose
  objects go with another one: routes with their table, entries with their
  ACL). Which aws-nuke type removes an object, and which property carries its
  name, is per-type knowledge, so it belongs next to the mapping.
- **janitor_reads**: the list calls aws-nuke's listers make beyond what the
  documents grant (today `NativeRead`'s `iam:ListGroups`, …). They are
  declared with the janitor entries and rendered into the documents
  (read-only, resource `*`).
- **conventions**: the names the samples already use (`bdzt`,
  `BULDOZ_TEST_ROLE_BOUNDARY`). testinfra's gate asserts that they equal its
  own `PREFIX`/`ROLE_PATH`, so neither side can drift.

**Pinned commit.** The artifact is pinned by the buldoz-aws commit the deploy
checks out. The deploy job already clones buldoz-aws (`PROVIDER_SHA`, main's
head at 02:30) for the registry bundle. `main.py` reads the artifact from that
checkout, the way `buldoz.toml` reads the bundle. The deploy status
(`deploy-test-infra`) records the commit and the artifact's sha256, so every
night says exactly which documents the runner carried. ◆1 covers the
alternative (a pin file in testinfra).

## The consumer (buldoz-testinfra)

- `main.py`: the generated managed policies come from
  `../../buldoz-aws/conformance/aws/runner-permissions.json`. If the file is
  missing or malformed, the deploy fails closed (synth error, stage `plan`).
  Names stay `buldoz-nightly-runner-gen-<n>` (in `INFRA_NAMES`, protected by
  the ceiling's `HandsOffTestInfra` and the kept `HandsOffTheInfrastructure`).
  The count varies with the artifact. When it shrinks, the plan deletes a
  `runner-gen-<n>`, and that delete must not trip the destructive guard:
  `shared.deploy.guard` gets an allowlist for these addresses (◆3).
- `deploy.py`: before `bdz plan`, a **gate** (below) runs on the artifact. A
  failure refuses the deploy (stage `gate`), reported like the destructive
  guard. The night then runs on the documents already applied.
- `janitor.py`: `TYPES`, `NAME`, `PATH`, `SETTINGS` and the default-VPC
  filters are built from the artifact's `janitor` (read from the nightly's
  buldoz-aws checkout, `PROVIDER_REF`), plus the hand-written entries that
  remain (Phase A not native, the M4 infra types until then). The engine stays
  here: scope filters from `policies.PREFIX`/`ROLE_PATH`, the allowlist
  (`PROTECTED`), the plain-Python guard, `MAX_REMOVALS`. The aws-nuke version pin moves to buldoz-aws (◆5): testinfra runs the version the consumed buldoz-aws commit names.
- `policies.py`: what remains is the infra statements, the janitor-shared
  account-wide reads not tied to a type (`sts:GetCallerIdentity`,
  `tag:GetResources`, …), `CloudControl`, `TestIamPassRole` while Phase A
  passes roles to services, the Phase A statements of types not native yet,
  and every deny.

## What stays in testinfra: the guard rules

1. **The ceiling** (bootstrap, root only, Antoine's change sets). Whatever
   any runner document says, the ceiling caps it: test-infra's own roles,
   policies, project, log group and schedule (`HandsOffTestInfra`), the
   bootstrap, the App key (`OnlyTheRunner`), sharing (`NoSharing`), IAM
   writes outside `/buldoz-test/`, unbounded roles and users, boundary
   changes, the region.
2. **The kept denies** in the runner's own documents (listed above). They
   repeat the ceiling's limits where the runner's documents can express them
   more narrowly (test policies only, no address transfers, no bucket
   exposure until A6).
3. **The escalation test and the scope gate.** They are one module
   (`deploy/tests/test_escalation.py`'s evaluator plus a new
   `aws/gate.py`) with two entry points: pytest, and the deploy's gate. The
   input is the ceiling, the kept documents, and whatever `documents` the
   artifact holds:
   - every `ATTACKS` step stays denied for the runner, a test role and a test
     user;
   - **never-grants**: `ESCALATION`, `ADDRESS_TRANSFERS`, `NoSharing`'s
     actions, `iam:CreateServiceLinkedRole`, `ses:SetActiveReceiptRuleSet`,
     `kms:PutKeyPolicy`, … stay denied on every probe resource;
   - **scope by probes**, replacing today's `WIDER_RESOURCE` and
     `GENERATED_ONLY` allowlists (◆4): for every write action an artifact
     statement allows, the evaluator must deny it on probe resources outside
     the scope (a name without the prefix, an IAM path outside
     `/buldoz-test/`, another region, test-infra's own names, the
     bootstrap's). A new statement that is wide in text but capped by a deny
     or the ceiling passes. One that reaches outside fails, whatever its Sid;
   - the conventions match, the documents fit IAM (6,144 characters each),
     and the role's managed-policy count stays under the quota (10 pinned,
     20 in the account).

The gate needs only the standard library and PyYAML (already in both
environments). It runs in three places:

| Where | On what | Effect |
|---|---|---|
| buldoz-aws CI, every PR | the PR's artifact against testinfra `main` (a job checks out buldoz-testinfra and runs `aws/gate.py --artifact ...`) | a PR that would open a path is red before merge |
| buldoz-testinfra CI, every PR | testinfra's guard rules against buldoz-aws `main`'s artifact (fetched), plus a fixture artifact checked in for offline runs | a change to a deny or to the evaluator is checked against what buldoz-aws really provides |
| the deploy job, every night | the artifact it is about to apply | the hard gate: nothing is applied when it fails |

## The security argument

- **Bound.** The runner's effective permissions are: (artifact allows ∪ kept
  hand-written allows) minus every explicit deny (kept denies, ceiling),
  intersected with the ceiling's allows (it is the role's permissions
  boundary). The deploy role, not the artifact, attaches the documents, so the
  artifact can only add documents to that one role, under names test-infra
  owns. A buldoz-aws PR can therefore widen the runner **only within the
  ceiling**, and the ceiling changes only by Antoine's root change set.
- **Checked on every change.** The gate runs on the buldoz-aws PR, again on
  testinfra changes, and again at the deploy that would apply it. A document
  that opens an attack path or reaches outside the test scope is never
  applied. At worst the night runs on the previous documents.
- **Nothing new in the trust path.** A label run (README § 5b) already runs
  the PR's code as the runner, so it reaches what the runner reaches, capped
  by the ceiling. Moving the documents' source to buldoz-aws gives a merged
  buldoz-aws commit no capability beyond that, and the gate makes it strictly
  narrower than "any code as the runner".
- **What is lost.** Antoine no longer reviews each runner widening: buldoz-aws
  PRs merge on green CI, and testinfra PRs wait for his go. That is the
  decided trade (the ceiling is the boundary). ◆8 offers a lighter
  notification instead of a review.
- **Residual.** Some widening inside the ceiling is visible only as a diff:
  more actions on `bdzt` objects, region-wide EC2 writes. The gate's probes
  catch reach, not quantity. The deploy status lists the actions the
  artifact added since the last applied one, so a widening shows up in
  GitHub the morning after.

## Batch runs before merge (◆2)

Today a batch's real-AWS run (label `real-aws` on the buldoz-aws PR) runs the
PR's head **under the runner the last deploy applied from buldoz-aws main**.
With the artifact on main only, the batch's new types have no permissions
until the batch merges. That is why #7 had to snapshot unmerged PRs, and why
G1 was first given hand-written statements kept in both modes.

Options:

- **(a) batch deploy (recommended).** The label workflow starts the deploy
  project (not the nightly) with `PROVIDER_REF=<PR head>`. The deploy applies
  the **union** of main's and the head's artifacts after the gate, then starts
  the nightly on the head. The next scheduled deploy goes back to main's.
  Bootstrap change (root): the batch starter's own policy also allows
  `codebuild:StartBuild` on `buldoz-bootstrap-deploy`. The ceiling's
  `OnlyTheScheduleStartsTheDeploy` binds only bounded roles, and the starter is
  not one. The deploy buildspec (embedded in the bootstrap) takes
  `PROVIDER_REF` as the head to read the artifact from, while still applying
  testinfra `main` and buldoz-aws `main`'s bundle. Taking the union means a
  main nightly that overlaps is not narrowed. Trust: an unmerged head's
  documents get applied (after the gate) until the next night. This is the
  same gate as today's label run (triage access to label, plus the
  `real-aws` environment's protection rules), and it reaches less than the
  PR's code already does when it runs as the runner.
- **(b) pending statements in testinfra**, as today: a testinfra PR per batch.
  This keeps the cost the plan removes.
- **(c) merge first, real AWS after**: the batch's first real run is the
  night after it merges. This loses the pre-merge gate that aws-coverage.md
  § Decided (3) chose.

## Removal of the hand-written native statements

Once the artifact path has run green for ◆7 nights and one batch run:

- `policies.py`: delete the statements in `GENERATED_COVERS` and their lists
  (`EC2_TYPES_UNDER_TEST`, `KEYS_UNDER_TEST`, `TOPICS_UNDER_TEST`,
  `BUCKET_READS`, the M4 infra lists, `EC2_NETWORKING_UNDER_TEST`, the G1
  lists, …), `GENERATED_COVERS`, `without_generated`. The managed policies
  `runner-infra`/`-native` that end up holding only denies are merged into
  `runner` (fewer policies on the role). A rename is a delete plus a create:
  run that one deploy with `BULDOZ_DEPLOY_ALLOW_DESTRUCTIVE=1`, by hand, as
  for any intended delete.
- `main.py`: drop the `runner_allows` switch (generated only).
- `aws/generated.py` and `aws/generated-allows.json`: gone (the generator
  lives in buldoz-aws). `test_generated_allows.py` becomes the gate's tests.
  The hand-vs-generated diff has served its purpose.
- `janitor.py`: `TYPES_BY_STATEMENT` keeps only the hand-written statements
  left (Phase A not native). `test_every_write_statement_of_the_runner_has_its_types`
  covers those, and buldoz-aws's `janitor:` test covers the rest.
- README: § Generated runner allows becomes § Runner permissions (from
  buldoz-aws). § Changing the infrastructure: "new types under test" moves
  to buldoz-aws.

Each later Phase A batch deletes its hand-written statement in a small
testinfra PR after it merges. Until then the statement is redundant but
harmless, because the ceiling still caps it.

## Migration steps

1. **buldoz-testinfra#7** (open): the snapshot covers A1 and G1. Tonight's
   deploy runs with `BULDOZ_CONFIG_RUNNER_ALLOWS=generated`. After green
   nights, flip `buldoz.toml` to `generated` (a testinfra PR).
2. **buldoz-aws: the artifact.** Move the generator (`aws/generated.py`'s
   `requirements`/`generate`) to `conformance/aws/runner_permissions.py`. Add
   `janitor:` to every samples file (from today's `TYPES_BY_STATEMENT`, `NAME`,
   `PATH`, `SETTINGS`), the currency test, and the samples-have-janitor test.
   The first artifact must equal #7's snapshot (same inputs). That equality is
   the step's acceptance test.
3. **buldoz-testinfra: the gate.** Factor the evaluator out of
   `test_escalation.py` into `aws/gate.py`. Add probe scoping and never-grants.
   Its tests run on the snapshot first (no consumer change yet).
4. **buldoz-aws CI: the gate job** (checks out buldoz-testinfra `main`, runs the
   gate on the PR's artifact).
5. **buldoz-testinfra: consume.** `main.py` and `janitor.py` read the artifact
   from the sibling checkout. Add the deploy gate, the status lines, and
   `runner-gen-*` deletes allowed by the guard (◆3). Keep the snapshot path
   behind `runner_allows = "generated"` for one more night as the fallback.
   Then add `runner_allows = "provider"`, which becomes the default.
6. **Batch deploy** (◆2a): bootstrap change set (root) + buldoz-aws's label
   workflow.
7. **Removal** (§ above), after ◆7 green nights.

Each step has its own PR. The testinfra PRs (1, 3, 5, 7) wait for Antoine's
go. So do the buldoz-aws ones that touch what the deploy applies (2, 4), per
◆8. Step 6 is a root change set.

## Tests

- **buldoz-aws:** artifact currency (`--check`); every sampled type has
  `janitor:` or a reason; the janitor entries name aws-nuke types of the
  pinned version (checked against that version's resource list, vendored with
  the pin in buldoz-aws, ◆5); the artifact's documents render without `not_rendered`; the
  first artifact equals testinfra#7's snapshot (step 2 only); the gate job.
- **buldoz-testinfra:** the gate on a fixture artifact. That includes
  negative fixtures: an artifact allowing `iam:CreateRole` without the
  boundary, `iam:PutRolePolicy` on `role/*`, `s3:PutBucketPolicy`,
  `ec2:AcceptAddressTransfer`, a statement on another region, a name without
  the prefix. Each must fail with the right reason. Also: the attack paths
  under the fixture and under buldoz-aws `main`'s artifact (CI fetch); the
  conventions check; size and count; `main.py` synth with the artifact (no
  delete of `runner-gen-<n>` beyond the guard's allowlist); the janitor config
  built from the artifact (types, scope filters, allowlist, guard) as
  `test_janitor.py` does today; the deploy's gate refusal reported like the
  destructive guard.
- **Real AWS:** the first night on the artifact path, then one batch run (◆2).
  The night's AccessDenied lines are the sufficiency check that M7.4 left
  to M7.5.

## Decisions (Antoine, 12-23)

1. **◆1 Commit consumed:** buldoz-aws `main` at deploy time, recorded in the
   deploy's status. No testinfra PR per batch.
2. **◆2 Batch runs before merge:** batch deploy with the union of main's and
   the head's artifacts (one root change set: the batch starter may start the
   deploy project).
3. **◆3 Shrinking artifacts:** the destructive guard allows deletes of
   `runner-gen-<n>` documents only; the runner role stays `protect`-ed and
   every other delete is still refused.
4. **◆4 Scope check:** probe-based (reach is checked, not per-action
   allowlists); buldoz-aws may add capped wide statements without a testinfra
   PR.
5. **◆5 aws-nuke:** the version pin **moves to buldoz-aws**, next to the
   janitor types it declares (with the vendored resource list of that
   version); testinfra's janitor engine runs the version the consumed
   buldoz-aws commit names.
6. **◆6 Growth:** no change now; decide when the count nears 16 (service
   wildcards, one document per service family, or a second runner role).
7. **◆7 Removal** of the hand-written native statements: after 3 green nights
   plus one green batch run on the artifact path.
8. **◆8 Review:** none beyond buldoz-aws's CI. buldoz-aws PRs that change the
   runner permissions merge on green CI like any other; the ceiling (root,
   Antoine's approval) and the gate are the boundary; the deploy status lists
   added actions.

<details><summary>The options as proposed</summary>

## Decisions (◆)

- ◆1 **Which buldoz-aws commit the deploy consumes.** (a) buldoz-aws `main` at
  deploy time, recorded in the status (recommended: no testinfra PR per
  batch, the goal); (b) a pin file in testinfra (`aws/PROVIDER_PIN`) bumped by
  PR. (b) is reviewed and stable, but it is a testinfra PR per batch again.
- ◆2 **Batch runs before merge**: (a) batch deploy with the union
  (recommended; a root change set), (b) pending statements in testinfra,
  (c) real AWS after merge only.
- ◆3 **When a `runner-gen-<n>` goes away** (the artifact shrinks): (a) the
  destructive guard allows deletes of those addresses only (recommended:
  they are documents on the runner, the role itself stays `protect`-ed);
  (b) render a fixed number of documents, empty ones holding a no-op
  statement; (c) keep refusing and run that deploy by hand with the override.
- ◆4 **Scope check**: (a) probe-based (recommended: buldoz-aws adds capped
  wide statements without a testinfra PR; reach is what is checked);
  (b) keep the per-action allowlists in testinfra, so a new wide action needs
  a testinfra PR.
- ◆5 **aws-nuke version and type names**: the pin stays in testinfra
  (machinery). buldoz-aws declares janitor types against it and checks them
  against a vendored type list of that version. A pin bump then needs a
  buldoz-aws check too. Alternative: move the pin to buldoz-aws.
- ◆6 **Growth**: 4 documents for ~40 types today. At this density Phase A
  (~50 types) doubles that, and Phase B (~200) exceeds 20 managed policies.
  Options when it nears 16: the renderer's `compact` (service wildcards where
  every matched action is required), one document per service family, or a
  second runner role for the batch runs. No change now. The gate pins the
  count.
- ◆7 **How many green nights before the removal** (proposal: 3 nights + one
  batch run on the artifact path).
- ◆8 **Review of artifact changes in buldoz-aws.** (a) none: buldoz-aws PRs
  merge on green CI, the gate and the ceiling are the boundary, and the
  deploy status lists added actions (recommended; the decided goal); (b)
  Antoine's go on PRs that change `runner-permissions.json`'s documents, like
  testinfra PRs. (b) keeps today's review but slows batches.

</details>

# Moving the AWS test infrastructure out of buldoz-aws

From `buldoz-aws/test-infra/` to this folder (`buldoz-testinfra/aws/`, history
kept), for the account owner. The account changes by **one in-place update of
the `buldoz-bootstrap` stack**; nothing is replaced, no name changes, the
state bucket, the store, the roles and the App key stay as they are.

Order: GitHub first (§ 1), then the stack update (§ 2), a deploy on the new
layout (§ 3), and only then the buldoz-aws pull request that removes
`test-infra/` (§ 4): until it is merged, the rollback (§ 5) is a stack update
alone.

## What changes

### The bootstrap stack (by hand, § 2)

Live template (read back 12-19) against `aws/bootstrap.cfn.yaml`:

| Where | Change | CloudFormation |
|---|---|---|
| `DeployProject` (`AWS::CodeBuild::Project`) `Environment.EnvironmentVariables` | + `TESTINFRA_REPO` = `${GitHubOwner}/${TestInfraRepo}` (`buldoz-dev/buldoz-testinfra`) | Modify, update with no interruption, **no replacement** |
| `DeployProject` `Source.BuildSpec` | the deploy job clones this repository's `main` next to buldoz-aws `main` (engine and buldoz-python still at buldoz-aws's pins, checked on their `main`), the checkout token covers the four repositories, and it runs `aws/deploy/deploy.py --sha <testinfra> --provider <buldoz-aws> --engine <buldoz>` from the buldoz-aws checkout; ASCII only | Modify, update with no interruption, **no replacement** |
| Parameter `TestInfraRepo` | new, default `buldoz-testinfra` | none (a parameter) |
| Parameter `ProviderRepo` | a `Description`; value kept | none |
| `Metadata` parameter group | + `TestInfraRepo` | none |
| Template `Description`, comments | point here; ASCII only | none |
| Output `ReaderRoleArn` `Description` | `README ? 2c` (as stored) → `README section 2c` | none (an output) |

Unchanged, on purpose: every logical id and name (`buldoz-bootstrap-state-…`,
`buldoz-bootstrap-ceiling`, `buldoz-bootstrap-deploy` role, project and log
group, `buldoz-bootstrap/github-app`, `buldoz-bootstrap-reader`); the ceiling's
`Description`, which still says `test-infra/bootstrap.cfn.yaml` (a managed
policy's description is create-only: changing it means a replacement, which a
named policy cannot even go through); every policy document (ceiling, deploy
role, reader role); `Source.Type` stays `NO_SOURCE` (the job clones with the
GitHub App token: no CodeBuild GitHub connection); `BULDOZ_STORE` and the
other variables. Expected change set: **one row, `Modify DeployProject`,
`Replacement: False`**.

The template stored for the stack has `?` where the file had `§`, `→` and `…`
(get-template, 12-19; the project's buildspec itself is byte for byte the
file): the template is ASCII now, and a test keeps it so.

### The Buldoz stack test-infra (by the next deploy, § 3)

Applied by the deploy job from this repository, with the same stack name,
store (`s3://<state bucket>/test-infra`), store id and project name: its plan
is **`1 update`**, the nightly project's buildspec (it also checks out
buldoz-testinfra at `TESTINFRA_REF`, runs `sweep.py`, `janitor.py` and
`report.py` from there). Names and descriptions are unchanged (some still say
`test-infra/policies.py`: a managed policy's description is create-only, and
the deploy refuses replacements).

### GitHub

- The deploy status `deploy-test-infra` goes on the deployed
  **buldoz-testinfra** commit.
- `nightly-aws` goes on the tested buldoz-aws commit (as before) **and** on the
  buldoz-testinfra commit the night ran; the deploy skips a night only when
  both commits are green and less than a week old.
- The failure-streak issue stays in **buldoz-aws** (label `nightly-aws`),
  deploy failures included.

## 1. GitHub (before the stack update)

1. Create the repository `buldoz-dev/buldoz-testinfra`: public, like the
   others; no README, licence or `.gitignore` (the local repository has them).
   Then push the local one:

   ```sh
   cd ~/Projects/buldoz/buldoz-testinfra
   git remote add origin git@github.com:buldoz-dev/buldoz-testinfra.git
   git push -u origin main
   ```

   (the pre-push hook refuses commits of the pre-publication history).
2. Protect `main` (Settings → Rules → Rulesets → New branch ruleset, target the
   default branch): require a pull request with 1 approval, **you as required
   reviewer** (*Require review from Code Owners*: `.github/CODEOWNERS` names
   you for every path), the status check `test` of the CI workflow, block force
   pushes and deletion. GitHub never lets an author approve their own pull
   request: one opened from your account (Claude's included) needs either
   another account's approval or you in the ruleset's bypass list, merging
   with *bypass* yourself. Write access to this
   `main` is now a root of trust: the deploy job runs `aws/deploy/deploy.py`
   from it with the unbounded deploy role (as buldoz-aws's `main` until now;
   buldoz-aws's `main` stays one too: its environment and pins run there).
3. Check that the **buldoz-ci** App's installation covers the repository:
   buldoz-dev → Settings → GitHub Apps → buldoz-ci → *Configure* →
   *Repository access*. Read 12-19 it is **All repositories** (not the
   *Only select repositories* of [README.md](README.md) § 3): the new
   repository is covered from its creation, nothing to do. With *Only select
   repositories*, add `buldoz-testinfra` → *Save*. Same installation id, same
   key: the secret does not change. Without it, the checkout token request names a
   repository the installation does not cover, GitHub refuses it, and the
   deploy fails before reporting anything (red in CodeBuild only).
4. Nothing for CodeBuild: both projects stay `NO_SOURCE` and clone with the
   App's token, so no CodeBuild GitHub connection or source credential is
   needed.

## 2. The stack update (root)

Either in **CloudShell** from the console signed in as root (eu-north-1;
*Actions* → *Upload file* → `aws/bootstrap.cfn.yaml`, which lands in `~`),
or on the laptop with the root login session `buldoz-test-root`
(`aws login --profile buldoz-test-root`). Below, `P` is empty in CloudShell
and the profile on the laptop; `T` is the template's path. Arrays, so the
lines work in bash (CloudShell) and zsh (the laptop) alike.

```sh
P=(--profile buldoz-test-root)            # CloudShell: P=()
T=aws/bootstrap.cfn.yaml                  # CloudShell: T=~/bootstrap.cfn.yaml
export AWS_REGION=eu-north-1
CS=(--stack-name buldoz-bootstrap --change-set-name move-to-buldoz-testinfra)

aws cloudformation create-change-set "${P[@]}" "${CS[@]}" --template-body "file://$T" \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=GitHubOwner,UsePreviousValue=true ParameterKey=ProviderRepo,UsePreviousValue=true \
    ParameterKey=EngineRepo,UsePreviousValue=true ParameterKey=PythonRepo,UsePreviousValue=true \
    ParameterKey=BuildArch,UsePreviousValue=true ParameterKey=TestInfraRepo,ParameterValue=buldoz-testinfra
aws cloudformation wait change-set-create-complete "${P[@]}" "${CS[@]}"
```

**Review.** Exactly one change, `Modify | DeployProject | AWS::CodeBuild::Project | False | Properties`:

```sh
aws cloudformation describe-change-set "${P[@]}" "${CS[@]}" --output table \
  --query 'Changes[].ResourceChange.[Action,LogicalResourceId,ResourceType,Replacement,join(`,`,Scope)]'
# which properties, and whether each one recreates anything: Environment and Source, Never
aws cloudformation describe-change-set "${P[@]}" "${CS[@]}" --output table \
  --query 'Changes[].ResourceChange.Details[].Target.[Attribute,Name,RequiresRecreation]'
```

(Rehearsed on Floci 12-19 with the live template as the stack: exactly that
one row; `Environment` and `Source`, `Never`; executed, `UPDATE_COMPLETE`, the
project's buildspec byte for byte the file.)

Anything else (another resource, `Replacement` `True` or `Conditional`,
`RequiresRecreation` other than `Never`): do not execute;
`aws cloudformation delete-change-set "${P[@]}" "${CS[@]}"` and tell me what it listed.

**Execute.**

```sh
aws cloudformation execute-change-set "${P[@]}" "${CS[@]}"
aws cloudformation wait stack-update-complete "${P[@]}" --stack-name buldoz-bootstrap
aws cloudformation describe-stacks "${P[@]}" --stack-name buldoz-bootstrap --query 'Stacks[0].StackStatus'  # UPDATE_COMPLETE
```

A failed update rolls itself back to the previous template
(`UPDATE_ROLLBACK_COMPLETE`); nothing is left half-changed. Termination
protection stays on. On the laptop, `aws logout --profile buldoz-test-root`
when done.

In the console instead: CloudFormation → *Stacks* → `buldoz-bootstrap` →
*Stack actions* → *Create change set for current stack* → *Replace current
template* → *Upload a template file* → `aws/bootstrap.cfn.yaml` → *Next*
(parameters: `TestInfraRepo` shows `buldoz-testinfra`, the others keep their
values) → *Next* → *Next* → tick the IAM acknowledgement → *Submit*; the
change set's *Changes* tab must show the one `Modify` of `DeployProject`,
*Replacement* `False` → *Execute change set*.

Check (the read-only profile is enough):

```sh
aws codebuild batch-get-projects --profile buldoz-test --names buldoz-bootstrap-deploy \
  --query 'projects[0].environment.environmentVariables[?name==`TESTINFRA_REPO`].value'
```

## 3. The first deploy on the new layout

Wait for 02:30, or start one (root is not bounded by the ceiling):
`aws codebuild start-build "${P[@]}" --project-name buldoz-bootstrap-deploy`.
Its log: the two clones, the plan with **`1 update`** (`nightly`, the
project's buildspec), `{"ok": true, "summary": "applied: 1 update"}`, then
`nightly started: buldoz-nightly-aws:… (timeout 90 min)` (the
buldoz-testinfra commit has no `nightly-aws` yet, so the night is not
skipped; if a nightly build is still running, `nightly not started: … still
running`, and the next night runs it). On GitHub: `deploy-test-infra` on the
buldoz-testinfra commit; after the night, `nightly-aws` on both commits.

## 4. buldoz-aws

Merge the pull request of the branch `infra/move-to-testinfra` (removes
`test-infra/`, points the README and the plan here) once § 3 is green. The
conformance suites stay in buldoz-aws; the nightly keeps running them from
there.

## 5. Rollback

Before § 4 is merged: put the previous template back, the same way as § 2.
It is buldoz-aws `main`'s `test-infra/bootstrap.cfn.yaml` (commit 3a6daa6, the
template live since 12-18):

```sh
git -C ~/Projects/buldoz/buldoz-aws show 3a6daa6:test-infra/bootstrap.cfn.yaml > /tmp/bootstrap-previous.cfn.yaml
T=/tmp/bootstrap-previous.cfn.yaml
CS=(--stack-name buldoz-bootstrap --change-set-name back-to-buldoz-aws)
aws cloudformation create-change-set "${P[@]}" "${CS[@]}" --template-body "file://$T" --capabilities CAPABILITY_NAMED_IAM \
  --parameters ParameterKey=GitHubOwner,UsePreviousValue=true ParameterKey=ProviderRepo,UsePreviousValue=true \
    ParameterKey=EngineRepo,UsePreviousValue=true ParameterKey=PythonRepo,UsePreviousValue=true \
    ParameterKey=BuildArch,UsePreviousValue=true
# review: again the one Modify of DeployProject, Replacement False; then execute and wait as in § 2
```

(`TestInfraRepo` is left out: the previous template does not declare it.) The
next deploy then applies test-infra from buldoz-aws `main` again, whose plan is
`1 update` (the nightly's buildspec back). Both directions of the test-infra
plan were rehearsed on Floci (12-19): old layout `8 create`, new layout
`1 update` (`nightly`), old again `1 update`. After § 4 is merged, revert that
merge in buldoz-aws first (a pull request with `git revert -m 1 <merge>`),
then the same. In either direction the state bucket, the store, the roles,
the secret and its value are untouched.

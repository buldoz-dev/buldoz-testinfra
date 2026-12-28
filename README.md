# Buldoz test infrastructure

The real-cloud test infrastructure of [Buldoz](https://github.com/buldoz-dev/buldoz):
the accounts, runners, janitors and GitHub reporting behind the nightly runs of
the providers' conformance suites on real clouds. The suites themselves stay in
the provider repositories (buldoz-aws `conformance/aws`, …); each night checks
out the provider at the commit under test and this repository at the commit
just deployed.

| Path | What |
|---|---|
| [`shared/`](shared) | cloud-neutral package: GitHub App reporting (narrowed tokens, statuses, one issue per failure streak, redaction), junit/sweep/janitor → the night's verdict, skip-if-unchanged, the `bdz` deploy runner (plan → guard → apply), the `*-nuke` janitor wrapper, the owner sweep (per-run store ids, rebuild + destroy, time budget; the listing of a run's leftovers) behind an owner-listing interface |
| [`aws/`](aws) | AWS (live): the CloudFormation bootstrap (`bootstrap.cfn.yaml`, by hand, rarely), the Buldoz stack `test-infra` the bootstrap's deploy job applies every night, the nightly CodeBuild run of buldoz-aws's suite, the aws-nuke janitor, the sweep through the tagging API. Owner's guide: [aws/README.md](aws/README.md); the move out of buldoz-aws: [aws/MIGRATION.md](aws/MIGRATION.md) |
| [`gcp/`](gcp) | GCP: planned (a Cloud Build runner) |
| [`azure/`](azure) | Azure: planned (a Container Apps job runner) |
| [`github/`](github) | the GitHub provider's tests in a sandbox organization: planned |

Each cloud folder has the same shape: a small bootstrap deployed by hand that
rarely changes (state storage, the runner's identity and its ceiling, the
schedule's trigger, the GitHub App key in that cloud's secret store, a budget),
then a `test-infra` stack applied by Buldoz itself, a scheduled runner, a
janitor, results reported on GitHub through the `buldoz-ci` App (one private
key per cloud). No cloud depends on another cloud's runner. Decisions: buldoz
`docs/plan/multicloud-probe.md` Part 3.

## Trust

The deploy jobs run this repository's `main` with their cloud's deploy
identity (on AWS: an IAM role the ceiling does not bound), so write access to
`main` is a root of trust: changes go through a reviewed pull request. Names,
account ids and addresses stay out of the repository (parameters, pseudo
parameters, the clouds' consoles), and the reports redact account ids.

## Development

The scripts are plain files run in the provider repository's environment, so a
local setup has the repositories side by side (as the jobs clone them):

```
~/…/buldoz             the engine (BULDOZ_REV of the provider)
~/…/buldoz-python      the Python packages (BULDOZ_PYTHON_REV of the engine)
~/…/buldoz-aws         the AWS provider and its suite
~/…/buldoz-testinfra   this repository
```

```sh
uv sync --locked
uvx ruff check .
uv run pytest -q            # shared/ and every cloud's unit tests (CI)
```

Tests against an emulator (Floci) or a real tool (aws-nuke) run in the
provider's environment: [aws/README.md](aws/README.md) § Checks.

## License

Apache-2.0 ([LICENSE](LICENSE)).

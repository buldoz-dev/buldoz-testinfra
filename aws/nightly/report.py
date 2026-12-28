"""Nightly report (buldoz-aws docs/plan/m4-real-aws.md § Reporting): put the
result of the real-AWS run on GitHub.

- a commit status ``nightly-aws`` on the tested buldoz-aws commit, linking to
  the CodeBuild logs, and the same status on the buldoz-testinfra commit the
  night ran (its sweep, janitor and report), so the deploy's skip-if-unchanged
  sees a change on either side (deploy.py);
- one issue per failure streak in buldoz-aws (label ``nightly-aws``): opened by
  the first red night, a comment per red night after that, a comment and
  closed by the next green one.

What makes a night red, ``pending`` or green, and the issue text:
``shared.results``. GitHub access (App JWT, narrowed token, statuses, the
streak): ``shared.github``; this module adds the AWS parts: the App key from
Secrets Manager, the account id out of every text, the night's names.

Usage::

    python report.py --secret-id buldoz-bootstrap/github-app --repo buldoz-dev/buldoz-aws \\
        --sha <commit> --engine <buldoz commit> --junit results.xml --sweep sweep.json \\
        [--leftovers leftovers.json] [--janitor janitor.json] [--url <build url>] \\
        [--testinfra-repo buldoz-dev/buldoz-testinfra --testinfra-sha <commit>]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # this repository: shared/

from shared import github as _github  # noqa: E402
from shared import results as _results  # noqa: E402
from shared.github import (  # noqa: E402,F401 - this module's API, as before the move
    API,
    REPORT_PERMISSIONS,
    USER_AGENT,
    GitHubError,
    Transport,
    app_jwt,
    installation_token,
    pem,
    streak,
    urllib_transport,
)
from shared.results import (  # noqa: E402,F401
    MAX_LISTED,
    janitor_results,
    junit_results,
    leftovers_results,
    sweep_results,
    unfinished,
    verdict,
)
from shared.results import listing as _listing  # noqa: E402,F401 - deploy.py's name for it

CONTEXT = "nightly-aws"
LABEL = "nightly-aws"
TITLE = "Nightly real-AWS run failing"
TESTINFRA_REPO = "buldoz-dev/buldoz-testinfra"

# The account id stays off GitHub (public repositories): an ARN's or a path's
# 12-digit field, and the account the job runs in wherever it appears.
_ACCOUNT_ENV = ("BULDOZ_TEST_AWS_ACCOUNT", "BULDOZ_CONFIG_AWS__ACCOUNT")  # nightly, deploy


def redact(value: Any, accounts: tuple[str, ...] | None = None) -> Any:
    """``value`` (text, or JSON made of lists and dicts) with every account id
    replaced by ``<account>``."""
    if accounts is None:
        accounts = tuple(a for a in map(os.environ.get, _ACCOUNT_ENV) if a and re.fullmatch(r"\d{12}", a))
    return _github.redact(value, accounts)


def app_from_secret(secret_id: str, region: str | None = None) -> dict[str, Any]:
    import botocore.session

    client = botocore.session.Session().create_client("secretsmanager", region_name=region)
    return _github.app_fields(json.loads(client.get_secret_value(SecretId=secret_id)["SecretString"]), secret_id)


class GitHub(_github.GitHub):
    """One repository's REST API: statuses (``nightly-aws`` by default), the
    streak issue (also used by deploy/deploy.py)."""

    context = CONTEXT
    label = LABEL
    title = TITLE

    def scrub(self, body: Any) -> Any:
        return redact(body)


def run_text(sha: str, engine: str, testinfra: str | None = None) -> str:
    """What a night ran, for the issue: the commits and the engine."""
    infra = f" (buldoz-testinfra `{testinfra[:12]}`)" if testinfra else ""
    return f"buldoz-aws `{sha[:12]}`{infra} with engine buldoz `{engine[:12]}`"


def details(*, sha: str, engine: str, url: str | None, summary: str, tests: dict[str, Any],
            sweep: dict[str, Any], janitor: dict[str, Any] | None = None, testinfra: str | None = None,
            leftovers: dict[str, Any] | None = None) -> str:
    return _results.details(run=run_text(sha, engine, testinfra), url=url, summary=summary, tests=tests,
                            sweep=sweep, janitor=janitor, leftovers=leftovers)


def publish(gh: GitHub, *, sha: str, engine: str, url: str | None, tests: dict[str, Any],
            sweep: dict[str, Any], janitor: dict[str, Any] | None = None,
            testinfra: tuple[GitHub, str] | None = None, leftovers: dict[str, Any] | None = None) -> dict[str, Any]:
    """Status on the buldoz-aws commit, the streak, then the same status on
    ``testinfra`` (its repository and commit) when given. ``sweep``: the sweep
    run before the tests; ``leftovers``: what the tests left, listed after them."""
    return _results.publish(gh, sha=sha, run=run_text(sha, engine, testinfra[1] if testinfra else None),
                            url=url, tests=tests, sweep=sweep, janitor=janitor, prefix="real AWS: ",
                            also=[testinfra] if testinfra else [], leftovers=leftovers)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--secret-id", default=os.environ.get("GITHUB_APP_SECRET"))
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"))
    parser.add_argument("--repo", default="buldoz-dev/buldoz-aws")
    parser.add_argument("--sha", required=True)
    parser.add_argument("--engine", required=True)
    parser.add_argument("--testinfra-repo", default=os.environ.get("TESTINFRA_REPO", TESTINFRA_REPO))
    parser.add_argument("--testinfra-sha", help="the buldoz-testinfra commit the night ran (status there too)")
    parser.add_argument("--junit", type=Path, required=True)
    parser.add_argument("--sweep", type=Path, help="the sweep's report (sweep.py, before the tests)")
    parser.add_argument("--leftovers", type=Path, help="what the tests left (sweep.py --leftovers, after them)")
    parser.add_argument("--janitor", type=Path)
    parser.add_argument("--url", default=os.environ.get("CODEBUILD_BUILD_URL"))
    args = parser.parse_args(argv)
    if not args.secret_id:
        parser.error("--secret-id (or GITHUB_APP_SECRET) is required")
    names = [args.repo.split("/")[1]] + ([args.testinfra_repo.split("/")[1]] if args.testinfra_sha else [])
    token = installation_token(app_from_secret(args.secret_id, args.region), repositories=names)
    testinfra = (GitHub(token, args.testinfra_repo), args.testinfra_sha) if args.testinfra_sha else None
    outcome = publish(GitHub(token, args.repo), sha=args.sha, engine=args.engine, url=args.url,
                      tests=junit_results(args.junit), sweep=sweep_results(args.sweep),
                      janitor=janitor_results(args.janitor), testinfra=testinfra,
                      leftovers=leftovers_results(args.leftovers))
    print(json.dumps(outcome))
    return 0


if __name__ == "__main__":
    sys.exit(main())

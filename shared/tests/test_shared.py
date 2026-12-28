"""shared/: what a cloud folder relies on beyond the AWS tests (aws/*/tests
exercise every module through the AWS layer)."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from shared import github, results, schedule, sweep

NOW = datetime(2026, 12, 19, 3, 0, tzinfo=UTC)


class Night(github.GitHub):
    context, label, title = "nightly-x", "nightly-x", "Nightly X failing"


class FakeApi:
    def __init__(self, statuses=None):
        self.calls, self.statuses = [], statuses or {}

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, json.loads(body) if body else None))
        if url.endswith("/access_tokens"):
            return 201, {"token": "ghs_x"}
        if "/commits/" in url:
            repo, sha = url.split("/repos/")[1].split("/commits/")
            return 200, self.statuses.get((repo, sha.split("/")[0]), [])
        if method == "GET":
            return 200, []
        return 201, {"number": 1}


def _key() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption()).decode()


def test_one_token_for_several_repositories():
    api = FakeApi()
    assert github.installation_token({"app_id": 1, "installation_id": 2, "private_key": _key()},
                                     repository="buldoz-aws", repositories=["buldoz-testinfra", "buldoz-aws"],
                                     transport=api) == "ghs_x"
    (_, url, scope), = api.calls
    assert url.endswith("/app/installations/2/access_tokens")
    assert scope == {"repositories": ["buldoz-aws", "buldoz-testinfra"], "permissions": github.REPORT_PERMISSIONS}
    with pytest.raises(github.GitHubError, match="no repository"):
        github.installation_token({"app_id": 1, "installation_id": 2, "private_key": ""}, transport=api)


def test_the_jwt_names_the_app_and_lasts_nine_minutes():
    header, payload, _ = github.app_jwt(42, _key(), now=1000).split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    assert claims == {"iat": 940, "exp": 1540, "iss": "42"}


def test_redact_takes_named_accounts_and_arn_fields():
    text = "arn:aws:iam::123456789012:role/x projects/210987654321/zones 1734567890123 999999999999"
    assert github.redact(text, ("999999999999",)) == \
        "arn:aws:iam::<account>:role/x projects/<account>/zones 1734567890123 <account>"


def test_a_night_on_two_commits_sets_both_statuses_and_one_streak(tmp_path):
    api = FakeApi()
    (tmp_path / "r.xml").write_text('<testsuite><testcase classname="t" name="a"><failure message="boom"/>'
                                    "</testcase></testsuite>")
    outcome = results.publish(Night("t", "o/provider", transport=api), sha="p" * 40, run="provider `ppp`",
                              url=None, tests=results.junit_results(tmp_path / "r.xml"),
                              sweep=results.sweep_results(None), prefix="real X: ",
                              also=[(Night("t", "o/testinfra", transport=api), "i" * 40)])
    assert outcome["state"] == "failure" and outcome["action"] == "opened"
    posted = [(url.split("/repos/")[1], body) for method, url, body in api.calls if method == "POST"]
    assert posted[0] == (f"o/provider/statuses/{'p' * 40}", {"state": "failure", "context": "nightly-x",
                                                             "description": "real X: 0 passed, 1 failed, 0 skipped"})
    assert posted[1][0] == "o/provider/issues" and "Run on provider `ppp`: " in posted[1][1]["body"]
    assert posted[2] == (f"o/testinfra/statuses/{'i' * 40}", {**posted[0][1]})


def _green(days):
    return [{"context": "nightly-x", "state": "success",
             "created_at": (NOW - timedelta(days=days)).isoformat().replace("+00:00", "Z")}]


def test_skip_needs_every_commit_green_within_the_week():
    api = FakeApi({("o/a", "1"): _green(1), ("o/b", "2"): _green(3), ("o/b", "3"): _green(8)})
    a, b = Night("t", "o/a", transport=api), Night("t", "o/b", transport=api)
    assert schedule.skip_reason([(a, "1"), (b, "2")], now=NOW) == "nightly skipped: already green 3d ago"
    assert schedule.skip_reason([(a, "1"), (b, "3")], now=NOW) is None  # one is due its weekly rerun
    assert schedule.skip_reason([(a, "1"), (b, "4")], now=NOW) is None  # one never tested
    assert schedule.skip_reason([], now=NOW) is None


def test_the_sweep_works_through_any_owner_listing(tmp_path):
    """A cloud gives ``discover`` and ``files``; the sweep needs nothing else."""
    store = sweep.store_id_for("project:build-1", "bdzrun")
    other = sweep.store_id_for("project:build-0", "bdzrun")
    assert len(store) == 26 and store.startswith("bdzrun") and sweep.valid_owner(store, "net-a")
    listed = {(store, "net-a"): ["id-1"], (other, "net-b"): ["id-2"]}
    seen = []

    def discover(accept, values, errors):
        seen.append(values)
        return {key: ids for key, ids in listed.items() if accept(key[0])}

    class Proc:
        returncode, stdout, stderr = 0, "", ""

    report = sweep.sweep(discover=discover, store_id=store, files=lambda stack: {"main.py": f"# {stack}\n"},
                         bdz=["bdz"], run_prefix="bdzrun", run=lambda command, cwd, timeout: Proc(),
                         workdir=tmp_path, finished=lambda errors: sweep.finished_from({other: "SUCCEEDED"}))
    assert [s["stack"] for s in report["stacks"]] == ["net-a", f"{other}/net-b"]
    assert (tmp_path / "net-a" / "main.py").read_text() == "# net-a\n"
    assert seen[0] is None  # other stores too: filtered by accept
    assert report["left"] == {"net-a": ["id-1"], f"{other}/net-b": ["id-2"]}  # the fake still lists them
    assert sweep.exit_code(report) == 1


def test_leftovers_list_this_runs_store_only_and_destroy_nothing():
    """After the tests: this run's markers, listed once (the sweep ran before
    the tests); leftovers are no failure, a failed listing call is."""
    store = sweep.store_id_for("project:build-1", "bdzrun")
    other = sweep.store_id_for("project:build-0", "bdzrun")
    listed = {(store, "net-a"): ["id-1", "id-going"], (other, "net-b"): ["id-2"]}
    seen = []

    def discover(accept, values, errors):
        seen.append(values)
        return {key: ids for key, ids in listed.items() if accept(key[0])}

    report = sweep.leftovers(discover=discover, store_id=store, deleting=lambda errors: lambda oid: "going" in oid)
    assert report == {"store_id": store, "left": {"net-a": ["id-1"]}, "deleting": {"net-a": ["id-going"]},
                      "errors": []}
    assert seen == [[store]] and sweep.leftovers_exit_code(report) == 0

    def denied(accept, values, errors):
        sweep.record(errors, "list", RuntimeError("denied"))
        return {}

    assert sweep.leftovers_exit_code(sweep.leftovers(discover=denied, store_id=store)) == 1


def test_the_budget_ends_a_reserve_before_the_build_does():
    assert sweep.budget_until(1000.0, 60, now=1000.0 + 25 * 60, reserve=300) == 30 * 60
    assert sweep.budget_until(1000.0, 60, now=1000.0 + 59 * 60) == 0
    assert sweep.budget_until(None, 60, now=0) == sweep.DEFAULT_BUDGET


def test_the_package_imports_no_cloud_sdk():
    for path in Path(__file__).resolve().parents[1].glob("*.py"):
        text = path.read_text("utf-8")
        assert "botocore" not in text and "boto3" not in text and "google.cloud" not in text, path.name

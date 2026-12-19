"""GitHub for the nightly jobs of any cloud, through a GitHub App.

The App's id, installation id and private key are one JSON secret in the
cloud's secret store (``{"app_id": …, "installation_id": …, "private_key":
"-----BEGIN…"}``; reading it is the cloud's part). This module signs a JWT
with the key and exchanges it for a one-hour installation token narrowed to
the repositories and permissions a report needs (the buildspecs mint their own
with openssl for the checkout, before this repository is on disk). The token
is never logged.

- ``GitHub``: one repository's REST API: commit statuses and the
  failure-streak issue (``context``, ``label``, ``title``: set by the cloud's
  subclass); every body it sends goes through ``scrub`` first;
- ``streak``: one issue per failure streak: opened by the first red result, a
  comment per red one after that, a comment and closed by the next green one;
- ``redact``: account ids out of what goes on GitHub (public repositories).
"""

from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from typing import Any

API = "https://api.github.com"
USER_AGENT = "buldoz-ci"  # the GitHub App's name (aws/README.md § 3; buldoz-nightly until 12-17)

# (method, url, headers, body) -> (status, parsed JSON or None)
Transport = Callable[[str, str, dict[str, str], bytes | None], tuple[int, Any]]


class GitHubError(RuntimeError):
    pass


# A 12-digit field of an ARN or a path (``arn:aws:iam::<id>:…``, ``projects/<id>/…``).
ACCOUNT_FIELD = re.compile(r"(?<=[:/])\d{12}(?=[:/]|$)")


def redact(value: Any, accounts: tuple[str, ...] = ()) -> Any:
    """``value`` (text, or JSON made of lists and dicts) with each of
    ``accounts`` and every ``ACCOUNT_FIELD`` replaced by ``<account>``."""
    if isinstance(value, str):
        for account in accounts:
            value = value.replace(account, "<account>")
        return ACCOUNT_FIELD.sub("<account>", value)
    if isinstance(value, list):
        return [redact(v, accounts) for v in value]
    if isinstance(value, dict):
        return {k: redact(v, accounts) for k, v in value.items()}
    return value


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, Any]:
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read()
            return response.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        raw = error.read()
        try:
            return error.code, json.loads(raw) if raw else None
        except json.JSONDecodeError:
            return error.code, {"message": raw.decode("utf-8", "replace")[:500]}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def app_jwt(app_id: str | int, private_key_pem: str, now: float | None = None) -> str:
    """RS256 JWT for the App: valid 9 minutes, issued a minute in the past to
    absorb clock skew (GitHub refuses more than 10 minutes)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    now = int(time.time() if now is None else now)
    header = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(app_id)},
                                 separators=(",", ":")).encode())
    key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
    signature = key.sign(f"{header}.{payload}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{_b64url(signature)}"


# The report token is narrowed to what reporting needs, on the reported
# repositories only; the App's contents:read is for the checkout token the
# buildspecs mint.
REPORT_PERMISSIONS = {"statuses": "write", "issues": "write", "metadata": "read"}


def installation_token(app: dict[str, Any], *, repository: str | None = None, repositories: Iterable[str] = (),
                       permissions: dict[str, str] | None = None, transport: Transport = urllib_transport,
                       api: str = API) -> str:
    """A token on ``repository`` and ``repositories`` (names, without the
    owner), with ``permissions`` (default ``REPORT_PERMISSIONS``)."""
    names = list(dict.fromkeys([*([repository] if repository else []), *repositories]))
    if not names:
        raise GitHubError("installation token: no repository named")
    jwt = app_jwt(app["app_id"], app["private_key"])
    scope = json.dumps({"repositories": names, "permissions": permissions or REPORT_PERMISSIONS}).encode()
    status, body = transport("POST", f"{api}/app/installations/{app['installation_id']}/access_tokens",
                             {"Authorization": f"Bearer {jwt}", "Accept": "application/vnd.github+json",
                              "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT,
                              "Content-Type": "application/json"}, scope)
    if status != 201 or not isinstance(body, dict) or "token" not in body:
        message = body.get("message") if isinstance(body, dict) else body
        raise GitHubError(f"installation token: HTTP {status}: {message}")
    return body["token"]


def pem(text: str) -> str:
    """The private key as PEM again when a console's key/value editor joined
    its lines: header, base64 body in 64-column lines, footer."""
    match = re.search(r"-----BEGIN ([A-Z ]+)-----(.*?)-----END \1-----", text, re.S)
    if not match:
        raise GitHubError("private_key: no PEM block (-----BEGIN … KEY-----)")
    body = re.sub(r"\s+", "", match.group(2))
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "\n".join([f"-----BEGIN {match.group(1)}-----", *lines, f"-----END {match.group(1)}-----", ""])


def app_fields(app: dict[str, Any], where: str) -> dict[str, Any]:
    """The secret's JSON checked (``where``: the secret, for the message), its
    key as PEM again."""
    missing = {"app_id", "installation_id", "private_key"} - set(app)
    if missing:
        raise GitHubError(f"secret {where}: missing {sorted(missing)}")
    return {**app, "private_key": pem(app["private_key"])}


class GitHub:
    """One repository's REST API: statuses, issues. A cloud's subclass sets
    the default status ``context``, the streak issue's ``label`` and ``title``,
    and what ``scrub`` takes out of every body sent."""

    context = ""
    label = ""
    title = ""

    def __init__(self, token: str, repo: str, transport: Transport = urllib_transport, api: str = API):
        self.token, self.repo, self.transport, self.api = token, repo, transport, api

    def scrub(self, body: Any) -> Any:
        return redact(body)

    def call(self, method: str, path: str, body: Any = None, ok: tuple[int, ...] = (200, 201)) -> Any:
        headers = {"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(self.scrub(body)).encode()  # every text this job puts on GitHub
        status, parsed = self.transport(method, f"{self.api}/repos/{self.repo}{path}", headers, data)
        if status not in ok:
            message = parsed.get("message") if isinstance(parsed, dict) else parsed
            raise GitHubError(f"{method} {path}: HTTP {status}: {message}")
        return parsed

    def status(self, sha: str, state: str, description: str, url: str | None, context: str | None = None) -> None:
        body = {"state": state, "context": context or self.context, "description": description[:140]}
        if url:
            body["target_url"] = url
        self.call("POST", f"/statuses/{sha}", body)

    def open_streak(self) -> dict[str, Any] | None:
        """The open streak issue: by label, else by title (GitHub drops a label
        it cannot apply, and a streak must not open an issue every night)."""
        for query in (f"state=open&labels={self.label}&per_page=10", "state=open&per_page=100"):
            issues = [i for i in self.call("GET", f"/issues?{query}") or []
                      if "pull_request" not in i and (self.label in query or i.get("title") == self.title)]
            if issues:
                return min(issues, key=lambda i: i["number"])
        return None


def streak(gh: GitHub, *, green: bool, body: str, close: bool = True) -> tuple[str, int | None]:
    """The failure-streak issue: opened by the first red result, a comment per
    red one after that, a comment and closed by the next green one (unless
    ``close`` is false: a green deploy does not end a streak, the night does).
    Returns (action, issue number)."""
    issue = gh.open_streak()
    if not green and issue is None:
        issue = gh.call("POST", "/issues", {"title": gh.title, "labels": [gh.label], "body": body})
        return "opened", issue["number"]
    if not green:
        gh.call("POST", f"/issues/{issue['number']}/comments", {"body": body})
        return "commented", issue["number"]
    if issue is not None and close:
        gh.call("POST", f"/issues/{issue['number']}/comments", {"body": f"Green again. {body}"})
        gh.call("PATCH", f"/issues/{issue['number']}", {"state": "closed", "state_reason": "completed"})
        return "closed", issue["number"]
    return "none", issue and issue["number"]

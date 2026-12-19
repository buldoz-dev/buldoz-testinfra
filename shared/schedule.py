"""Skip-if-unchanged, for any cloud's deploy job: the night re-applies the
test-infra stack every time, but runs the tests only when something moved.

A night tests several commits together (the provider repository's, this
repository's). It is skipped when every one of them already carries a green
status of the nightly's context, less than ``RERUN_AFTER`` old: nothing moved
since a green night. The weekly rerun still catches changes on the cloud's
side. GitHub lists a commit's statuses newest first; only the latest of the
context counts (a red night after a green one means test again; so does a
``pending`` one, a cleanup cut short).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime, timedelta

from shared.github import GitHub

RERUN_AFTER = timedelta(days=7)  # a green commit is tested again after this


def last_green(gh: GitHub, sha: str, context: str | None = None) -> datetime | None:
    """When ``sha``'s latest status of ``context`` (default ``gh.context``)
    was set, if it is green."""
    context = context or gh.context
    for status in gh.call("GET", f"/commits/{sha}/statuses?per_page=100") or []:
        if status.get("context") == context:
            if status.get("state") != "success":
                return None
            return datetime.fromisoformat(status["created_at"].replace("Z", "+00:00"))
    return None


def skip_reason(commits: Iterable[tuple[GitHub, str]], *, now: datetime, context: str | None = None,
                rerun_after: timedelta = RERUN_AFTER) -> str | None:
    """Why the nightly is not needed on ``commits`` (``(repository, sha)``
    pairs), or None to run it: each one's latest ``context`` status green and
    younger than ``rerun_after``. The age said is the oldest of them."""
    ages = []
    for gh, sha in commits:
        green = last_green(gh, sha, context)
        if green is None or now - green >= rerun_after:
            return None
        ages.append(now - green)
    if not ages:
        return None
    age = max(ages)
    ago = f"{age.days}d" if age.days else f"{age.seconds // 3600}h"
    return f"nightly skipped: already green {ago} ago"

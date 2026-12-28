"""Cloud-neutral pieces of Buldoz's real-cloud test infrastructure.

Every cloud folder (``aws/``, later ``gcp/``, ``azure/``, ``github/``) runs the
same shape of night: a deploy job applies that cloud's test-infra stack and
starts the nightly run, which sweeps what earlier runs left through Buldoz's
ownership markers, runs a provider's conformance suite, lists what the tests
left (for the next night's sweep), runs a janitor (a ``*-nuke`` tool) on what
is still there and reports on GitHub. What does not depend on the cloud
lives here; each cloud adds its own clients, names, filters and runner:

- ``github``: the GitHub App (JWT, narrowed installation tokens, the PEM a
  console flattened), commit statuses, the failure-streak issue, redaction;
- ``results``: junit, sweep, leftovers and janitor reports → the night's
  verdict and the text put on GitHub;
- ``schedule``: skip a night whose commits are already green (and rerun
  after a week);
- ``deploy``: bundle → init → plan → guard → apply with ``bdz``, and its report;
- ``nuke``: a ``*-nuke`` wrapper (pinned download, JSON log, dry run →
  guard → approved-only real run);
- ``sweep``: per-run store ids, the stack sweep (rebuild + destroy in a
  throwaway project) behind an owner-discovery interface, the time budget,
  the listing of a run's leftovers.

The scripts of a cloud folder are plain files run with the provider
repository's environment (``uv run`` from its checkout); they put this
repository's root on ``sys.path`` and import ``shared.<module>``. Nothing here
imports a cloud SDK.
"""

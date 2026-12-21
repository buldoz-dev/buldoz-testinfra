"""The runner's generated allow documents (engine 18 § Build order, M7.5): the
AWS provider's own ``Permissions`` answers rendered as ``aws-iam-policy``
documents for everything the nightly suite does *through the engine*, checked
in as ``aws/generated-allows.json`` and diffed against the hand-written allows
(nightly/tests/test_generated_allows.py). The provider machinery is buldoz-aws
M7.4 (docs/plan/m7-aws-permissions.md); this module only feeds it the nightly's
inputs and stores the result.

**Generation input** (what the matrix exercises, conformance/aws/matrix.py):

- every sampled type (``conformance/aws/samples``) × every engine operation
  ``check_permissions`` asks about (the contract kit's list), with the sample's
  properties as the desired values — every ``{placeholder}`` a ``*bdzt*``
  pattern, the names the runner may touch, so the rendered resources carry the
  same prefix scope as the hand-written allows;
- ``owned_types`` (the Tagging API index the sweep and ``by_owner`` use).

Not the Cloud Control tier (test_generic's real-AWS queue): its answers put the
handler's permissions on resource ``any`` (``possible``, M7.4 as built), which
would wash out the name scope, and the handler's real calls land on the same
``bdzt``-named objects the native statements cover; the hand-written
``CloudControl`` statement (the caller's region-bound ``cloudformation:*``
calls) stays, generated mode included.

Phases are folded into one (a single runner role holds the union anyway) and
the render runs with ``scope_tags=False`` and no marker guard: the nightly runs
many stacks under one role, so marker conditions pinned to one stack's values
would break it — the ``bdzt`` prefix, the ceiling and the kept hand-written
denies are the scope, as they are for the hand-written allows.

**Not generated, stays hand-written** (the diff test's allowlist, categories
there): the infra statements (GitHub App secret, own logs and builds), the
janitor's extra listers, the suite's own out-of-band drift calls and verify
reads, the Phase A services (their types are not native yet), and every Deny.

Run from the buldoz-aws checkout (the generator needs its environment):

    cd ../buldoz-aws && uv run python ../buldoz-testinfra/aws/generated.py --write

and review the snapshot's diff like a policy change. Regenerate whenever
buldoz-aws's mappings or samples move (the meta hashes say when:
test_generated_allows's currency test compares them in buldoz-aws's
environment, and is skipped in this repository's bare CI).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SNAPSHOT = Path(__file__).with_name("generated-allows.json")
# stand-ins in the stored documents; main.py replaces them with the deploy's values
SENTINEL_ACCOUNT = "111111111111"
SENTINEL_REGION = "zz-sentinel-1"
NAME_PREFIX = "buldoz-nightly-runner-gen"  # document n -> managed policy <prefix>-<n>
PLACEHOLDERS = {"account": SENTINEL_ACCOUNT, "region": SENTINEL_REGION, "partition": "aws",
                "role_path": "/buldoz-test/",
                "boundary": f"arn:aws:iam::{SENTINEL_ACCOUNT}:policy/buldoz-bootstrap-ceiling"}


# ---- the snapshot, read with nothing but the standard library (policies.py, main.py, CI tests)


def load() -> dict[str, Any]:
    return json.loads(SNAPSHOT.read_text("utf-8"))


def document_names() -> list[str]:
    return [d["name"] for d in load()["documents"]]


def documents(*, account: str, region: str) -> list[tuple[str, dict[str, Any]]]:
    """``[(managed policy name, policy document)]`` with the sentinels replaced."""
    out = []
    for doc in load()["documents"]:
        text = json.dumps(doc["policy"]).replace(SENTINEL_ACCOUNT, account).replace(SENTINEL_REGION, region)
        out.append((doc["name"], json.loads(text)))
    return out


# ---- the generator (buldoz-aws's environment: imports inside)


def _filled(value: Any) -> Any:
    """A sample's values as the runner sees them: a whole-string need
    (``{role.Arn}``) a reference, every other placeholder from PLACEHOLDERS or
    a ``*bdzt*`` pattern (``{name}``: the test names carry the prefix)."""
    if isinstance(value, str):
        if re.fullmatch(r"\{[a-z_]+\.[A-Za-z0-9_.]+\}", value):
            return {"$t": "ref"}
        return re.sub(r"\{([^}]+)\}", lambda m: PLACEHOLDERS.get(m.group(1), "*bdzt*"), value)
    if isinstance(value, dict):
        return {k: _filled(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_filled(v) for v in value]
    return value


def requirements() -> list[dict[str, Any]]:
    """The suite's neutral requirements, phases folded (one role takes the union)."""
    import yaml

    from buldoz_aws.cloud import AwsCloud
    from buldoz_aws.provider import BUNDLE, Extension
    from buldoz_aws.registry import REPO
    from buldoz_provider.contract_kit import _permission_operations
    from buldoz_provider.permissions import Query
    from buldoz_provider.registry import Registry

    registry = Registry(BUNDLE)
    index = json.loads((BUNDLE / "index.json").read_text("utf-8"))
    ext = Extension(registry, index, AwsCloud(registry))
    instance = {"partition": "aws", "account": SENTINEL_ACCOUNT, "region": SENTINEL_REGION}
    # the values are irrelevant: the render drops tag conditions (scope_tags=False)
    tags = {"buldoz:managed-by": "*", "buldoz:stack": "*"}

    def ask(type_name: str | None, operation: str, *, desired: dict[str, Any] | None = None
            ) -> list[dict[str, Any]]:
        phase = "observe" if operation.startswith("observe:") or operation == "identify:recover" else "apply"
        query = Query(query_id=1, phase=phase, type=type_name or "", operation=operation,
                      ownership_tags=tags, desired=desired)
        spec = registry.get(type_name) if type_name else None
        reqs = ext.permission_requirements(spec, query, instance) or []
        return [{**r, "phase": ""} for r in reqs]

    samples: dict[str, dict[str, Any]] = {}
    for path in sorted((REPO / "conformance" / "aws" / "samples").rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text("utf-8"))
        if isinstance(doc, dict) and "type" in doc and "sample" in doc:
            samples[doc["type"]] = _filled(doc["sample"])

    out: list[dict[str, Any]] = []
    for type_name, sample in samples.items():
        for operation in _permission_operations(registry.bundle.entry(type_name)):
            out += ask(type_name, operation, desired=sample)
    out += ask(None, "owned_types")  # the Tagging API index (the sweep, by_owner)
    return out


def generate() -> dict[str, Any]:
    """The snapshot's content: documents, warnings, and the inputs' hashes."""
    from buldoz_aws.permissions import render
    from buldoz_aws.permissions.runtime import data

    rendered = render.render(requirements(), name_prefix=NAME_PREFIX, scope_tags=False, guard_markers=False)
    if rendered["not_rendered"]:
        raise SystemExit(f"not rendered: {rendered['not_rendered']}")
    derived = data()

    def digest(value: Any) -> str:
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()

    return {
        "//": "generated runner allows (M7.5): aws/generated.py --write, from the buldoz-aws "
              "checkout's environment; do not edit by hand",
        "meta": {"mappings": digest(derived["mappings"]), "service_reference": digest(derived["service_reference"]),
                 "account": SENTINEL_ACCOUNT, "region": SENTINEL_REGION},
        "documents": [{"name": d["name"], "policy": json.loads(d["content"])} for d in rendered["documents"]],
        "warnings": [{"code": w["code"], "message": w["message"]} for w in rendered["warnings"]],
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help=f"write {SNAPSHOT.name}")
    parser.add_argument("--check", action="store_true", help="fail when the snapshot is stale")
    args = parser.parse_args(argv)
    snapshot = generate()
    text = json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n"
    current = SNAPSHOT.read_text("utf-8") if SNAPSHOT.exists() else ""
    if args.write:
        SNAPSHOT.write_text(text, "utf-8")
        print(f"wrote {SNAPSHOT} ({len(snapshot['documents'])} documents)")
        return 0
    if args.check:
        if text != current:
            print(f"{SNAPSHOT.name} is stale: regenerate with --write and review the diff", file=sys.stderr)
            return 1
        print(f"{SNAPSHOT.name} is current")
        return 0
    actions = sorted({a for d in snapshot["documents"] for s in d["policy"]["Statement"]
                      for a in (s["Action"] if isinstance(s["Action"], list) else [s["Action"]])})
    print(f"{len(snapshot['documents'])} documents, {len(actions)} distinct actions, "
          f"{len(snapshot['warnings'])} warnings{'' if text == current else ' (snapshot stale)'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

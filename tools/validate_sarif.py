#!/usr/bin/env python3
"""Validate SARIF files against the official SARIF 2.1.0 JSON schema.

    python3 -m pip install jsonschema
    python3 tools/validate_sarif.py sarif/testdata/*.golden.sarif

The schema is the one in the OASIS SARIF repository
(https://github.com/oasis-tcs/sarif-spec). It is governed by the OASIS IPR
policy rather than an open-source license, so it is not copied into this
repository: this script downloads it at a fixed commit, checks its SHA-256 and
keeps it in a cache folder. Pass --schema FILE to use a copy you already have.

After the schema, each file is checked for what code scanning tools need and
the schema does not require: every result names a rule that exists, carries a
message, a physical location and a fingerprint, and every codeFlow has steps
with a location and a message.

Works on Python 3.9 and newer. Exit status: 0 valid, 1 not valid, 2 usage.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterator, List

SCHEMA_COMMIT = "a560296ca8c921f3bdb8d4a8db57ab83dae968a7"
SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/"
    + SCHEMA_COMMIT
    + "/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return Path(base) / "eyalsec-cli"


def load_schema(path: str | None) -> Dict[str, Any]:
    """Return the schema, from PATH or from the cache, downloading it once."""
    if path:
        data = Path(path).read_bytes()
    else:
        cached = cache_dir() / ("sarif-schema-2.1.0-" + SCHEMA_COMMIT[:12] + ".json")
        if cached.is_file():
            data = cached.read_bytes()
        else:
            with urllib.request.urlopen(SCHEMA_URL, timeout=60) as resp:  # noqa: S310 (fixed https URL)
                data = resp.read()
            if hashlib.sha256(data).hexdigest() == SCHEMA_SHA256:
                cached.parent.mkdir(parents=True, exist_ok=True)
                cached.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    if digest != SCHEMA_SHA256:
        raise SystemExit(
            "the SARIF schema does not have the expected SHA-256\n"
            "  expected " + SCHEMA_SHA256 + "\n  got      " + digest
        )
    schema: Dict[str, Any] = json.loads(data)
    return schema


def schema_errors(schema: Dict[str, Any], doc: Any) -> List[str]:
    import jsonschema

    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    validator = cls(schema)
    out = []
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        where = "/".join(str(p) for p in err.absolute_path) or "(top level)"
        out.append(where + ": " + err.message)
    return out


def artifact_uris(node: Any) -> Iterator[str]:
    """Every artifactLocation.uri under node."""
    if isinstance(node, dict):
        uri = (node.get("artifactLocation") or {}).get("uri") if isinstance(node.get("artifactLocation"), dict) else None
        if isinstance(uri, str):
            yield uri
        for child in node.values():
            yield from artifact_uris(child)
    elif isinstance(node, list):
        for child in node:
            yield from artifact_uris(child)


def code_scanning_errors(doc: Any) -> Iterator[str]:
    """What a code scanning tool needs beyond the schema."""
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
        yield "version is not 2.1.0"
        return
    seen_ids = set()
    for ri, run in enumerate(doc.get("runs") or []):
        at = "runs/%d" % ri
        driver = (run.get("tool") or {}).get("driver") or {}
        if not driver.get("name"):
            yield at + ": tool.driver.name is empty"
        auto = (run.get("automationDetails") or {}).get("id")
        if auto is not None:
            if auto in seen_ids:
                yield at + ": automationDetails.id %r is used by an earlier run" % auto
            seen_ids.add(auto)
        rules = driver.get("rules") or []
        ids = [r.get("id") for r in rules]
        if len(ids) != len(set(ids)):
            yield at + ": two rules share an id"
        for qi, res in enumerate(run.get("results") or []):
            rat = "%s/results/%d" % (at, qi)
            rule_id = res.get("ruleId")
            if rule_id not in ids:
                yield rat + ": ruleId %r is not one of the run's rules" % rule_id
            idx = res.get("ruleIndex")
            if idx is not None and (not 0 <= idx < len(ids) or ids[idx] != rule_id):
                yield rat + ": ruleIndex %r does not point at rule %r" % (idx, rule_id)
            if not (res.get("message") or {}).get("text"):
                yield rat + ": message.text is empty"
            locs = res.get("locations") or []
            if not locs:
                yield rat + ": no location"
            for loc in locs:
                uri = ((loc.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
                if not uri:
                    yield rat + ": a location has no physicalLocation.artifactLocation.uri"
            for uri in artifact_uris(res):
                scheme = uri.split("://", 1)[0].lower() if "://" in uri else "file"
                if scheme != "file":
                    yield rat + ": the location %r is not a file; GitHub refuses an upload with such a location" % uri
            if not res.get("partialFingerprints"):
                yield rat + ": no partialFingerprints"
            for fi, flow in enumerate(res.get("codeFlows") or []):
                fat = "%s/codeFlows/%d" % (rat, fi)
                threads = flow.get("threadFlows") or []
                if not threads:
                    yield fat + ": no threadFlows"
                for thread in threads:
                    steps = thread.get("locations") or []
                    if len(steps) < 2:
                        yield fat + ": a threadFlow has fewer than two steps"
                    for step in steps:
                        loc = step.get("location") or {}
                        uri = ((loc.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri")
                        if not uri:
                            yield fat + ": a step has no physical location"
                        if not (loc.get("message") or {}).get("text"):
                            yield fat + ": a step has no message"


def validate(schema: Dict[str, Any], path: str) -> List[str]:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        return ["cannot read as JSON: %s" % exc]
    errors = schema_errors(schema, doc)
    errors.extend(code_scanning_errors(doc))
    return errors


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate SARIF 2.1.0 files against the official schema.")
    parser.add_argument("files", nargs="+", help="SARIF files to check")
    parser.add_argument("--schema", help="a local copy of sarif-schema-2.1.0.json (default: download once and cache)")
    args = parser.parse_args(argv)
    try:
        import jsonschema  # noqa: F401
    except ImportError:
        print("the jsonschema package is needed: python3 -m pip install jsonschema", file=sys.stderr)
        return 2
    schema = load_schema(args.schema)
    status = 0
    for path in args.files:
        errors = validate(schema, path)
        if errors:
            status = 1
            print("%s: NOT VALID" % path)
            for err in errors:
                print("  " + err)
        else:
            print("%s: valid SARIF 2.1.0" % path)
    return status


if __name__ == "__main__":
    raise SystemExit(main())

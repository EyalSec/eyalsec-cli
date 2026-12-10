"""Tests for tools/validate_sarif.py, and the schema check of the golden files.

    python3 -m pip install jsonschema pytest
    python3 -m pytest tools

The golden files are what `eyalsec-cli events export --format sarif` writes for
the exports in sarif/testdata (the Go tests in ./sarif pin them byte for byte),
so a pass here means the CLI's output is valid SARIF 2.1.0.
"""

from __future__ import annotations

import copy
import glob
import json
import os

import pytest

import validate_sarif

HERE = os.path.dirname(os.path.abspath(__file__))
TESTDATA = os.path.join(HERE, "..", "sarif", "testdata")
GOLDEN = sorted(glob.glob(os.path.join(TESTDATA, "*.golden.sarif")))


@pytest.fixture(scope="module")
def schema():
    return validate_sarif.load_schema(os.environ.get("SARIF_SCHEMA"))


def load(name):
    with open(os.path.join(TESTDATA, name), encoding="utf-8") as fh:
        return json.load(fh)


def test_there_are_golden_files():
    assert len(GOLDEN) >= 3


@pytest.mark.parametrize("path", GOLDEN, ids=os.path.basename)
def test_golden_file_is_valid_sarif(schema, path):
    assert validate_sarif.validate(schema, path) == []


@pytest.mark.parametrize("name", ["export-python.sarif", "export-empty.sarif", "export-two-products.sarif"])
def test_input_fixture_is_valid_sarif(schema, name):
    """The export as the API returns it: valid SARIF, before it is prepared for a code host."""
    assert validate_sarif.schema_errors(schema, load(name)) == []


def test_an_export_is_prepared_before_it_goes_to_a_code_host():
    # As exported, an event that names no file is located at a URI of its own...
    errors = "\n".join(validate_sarif.code_scanning_errors(load("export-python.sarif")))
    assert "the location 'eyalsec://machine/worker-02' is not a file" in errors
    # ...and the prepared file places every result in the checkout.
    assert list(validate_sarif.code_scanning_errors(load("export-python.golden.sarif"))) == []


def test_schema_violation_is_reported(schema):
    doc = load("export-python.golden.sarif")
    doc["runs"][0]["results"][0]["level"] = "fatal"  # not one of SARIF's levels
    del doc["runs"][0]["tool"]["driver"]["name"]  # required by the schema
    errors = validate_sarif.schema_errors(schema, doc)
    assert any("fatal" in e for e in errors)
    assert any("'name' is a required property" in e for e in errors)


def test_code_scanning_problems_are_reported():
    good = load("export-python.golden.sarif")
    assert list(validate_sarif.code_scanning_errors(good)) == []

    doc = copy.deepcopy(good)
    res = doc["runs"][0]["results"]
    res[0]["ruleIndex"] = 2  # points at another rule
    res[1]["ruleId"] = "no such rule"
    del res[2]["partialFingerprints"]
    res[3]["locations"] = []
    res[0]["codeFlows"][0]["threadFlows"][0]["locations"][0]["location"].pop("message")
    res[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "eyalsec://machine/web-01"
    errors = "\n".join(validate_sarif.code_scanning_errors(doc))
    assert "the location 'eyalsec://machine/web-01' is not a file" in errors
    assert "ruleIndex 2 does not point at rule 'os system'" in errors
    assert "ruleId 'no such rule' is not one of the run's rules" in errors
    assert "no partialFingerprints" in errors
    assert "no location" in errors
    assert "a step has no message" in errors


def test_two_runs_must_not_share_a_category():
    doc = load("export-two-products.golden.sarif")
    assert list(validate_sarif.code_scanning_errors(doc)) == []
    doc["runs"][1]["automationDetails"]["id"] = doc["runs"][0]["automationDetails"]["id"]
    assert any("used by an earlier run" in e for e in validate_sarif.code_scanning_errors(doc))


def test_unreadable_file(schema, tmp_path):
    bad = tmp_path / "bad.sarif"
    bad.write_text("not json", encoding="utf-8")
    assert validate_sarif.validate(schema, str(bad))[0].startswith("cannot read as JSON")


def test_wrong_schema_is_refused(tmp_path):
    other = tmp_path / "schema.json"
    other.write_text("{}", encoding="utf-8")
    with pytest.raises(SystemExit):
        validate_sarif.load_schema(str(other))


def test_main_exit_status(tmp_path, capsys):
    args = ["--schema", os.environ["SARIF_SCHEMA"]] if os.environ.get("SARIF_SCHEMA") else []
    assert validate_sarif.main(args + GOLDEN) == 0
    bad = tmp_path / "bad.sarif"
    bad.write_text('{"version": "2.1.0"}', encoding="utf-8")
    assert validate_sarif.main(args + [str(bad)]) == 1
    assert "NOT VALID" in capsys.readouterr().out

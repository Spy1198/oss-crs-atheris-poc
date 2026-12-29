"""The survey's classifier: which harnesses check a result, and which only see crashes."""

import importlib.util
from pathlib import Path

import pytest

PATH = Path(__file__).resolve().parents[1] / "survey" / "classify_oss_fuzz.py"
SPEC = importlib.util.spec_from_file_location("classify_oss_fuzz", PATH)
classify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(classify)


@pytest.mark.parametrize(
    "body",
    [
        "assert parse(dump(x)) == x",
        "if parse(dump(x)) != x: raise RuntimeError('round trip')",
        "self.assertEqual(parse(dump(x)), x)",
    ],
)
def test_checks_results(body):
    assert classify.checks_results(body)


@pytest.mark.parametrize(
    "source",
    [
        "parse(data)",
        "try:\n    parse(data)\nexcept ValueError:\n    pass",
        "try:\n    parse(data)\nexcept ValueError as err:\n    raise err",
        "try:\n    parse(data)\nexcept ValueError:\n    raise",
        "result = parse(data)\nif result != None:\n    result.close()",
    ],
)
def test_only_crashes(source):
    assert not classify.checks_results(source)


def test_only_atheris_files_are_harnesses():
    assert classify.is_harness("import atheris\natheris.Setup(sys.argv, TestOneInput)")
    assert not classify.is_harness("import atheris  # helper module without a fuzz target")

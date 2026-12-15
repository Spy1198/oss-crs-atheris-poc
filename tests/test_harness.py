# SPDX-License-Identifier: Apache-2.0
"""Replay the seeds and the saved findings through the harness.

Run with: .venv/bin/python -m pytest -q tests
"""

import importlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _harness(monkeypatch, strict: bool):
    monkeypatch.setenv("ISODATE_FUZZ_STRICT", "1" if strict else "0")
    import fuzz_isodate_roundtrip

    return importlib.reload(fuzz_isodate_roundtrip)


@pytest.mark.parametrize("seed", sorted((ROOT / "seeds").iterdir()), ids=lambda p: p.name)
def test_seeds_pass(monkeypatch, seed):
    _harness(monkeypatch, strict=True).TestOneInput(seed.read_bytes())


@pytest.mark.parametrize(
    "name, error",
    [
        ("known-overflow-parse_duration", OverflowError),  # gweis/isodate#107
        ("known-offset-out-of-range", ValueError),  # gweis/isodate#122
        ("known-ordinal-day-overflow", OverflowError),  # gweis/isodate#128
    ],
)
def test_known_findings_are_skipped_unless_strict(monkeypatch, name, error):
    data = (ROOT / "findings" / name).read_bytes()
    _harness(monkeypatch, strict=False).TestOneInput(data)
    with pytest.raises(error):
        _harness(monkeypatch, strict=True).TestOneInput(data)


@pytest.mark.parametrize(
    "name, exponent",
    [("new-duration-isoformat-scientific", "E+"), ("new-duration-isoformat-scientific-small", "E-")],
)
def test_new_finding_reproduces_in_strict_mode(monkeypatch, name, exponent):
    harness = _harness(monkeypatch, strict=True)
    data = (ROOT / "findings" / name).read_bytes()
    with pytest.raises(harness.RoundTripMismatch, match=exponent):
        harness.TestOneInput(data)


def test_minimal_new_finding():
    import isodate

    text = "P" + "1" + "0" * 28 + "M"  # 29 digits: one past Decimal's default precision
    formatted = isodate.duration_isoformat(isodate.parse_duration(text))
    assert formatted == "P1.000000000000000000000000000E+28M"  # documents the bug as of isodate 0.7.2

    small = isodate.duration_isoformat(isodate.parse_duration("P0.0000001Y"))
    assert small == "P1E-7Y"  # also the bug: str(Decimal) uses an exponent below 1e-6

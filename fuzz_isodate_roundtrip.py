#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Atheris harness for isodate: all four parsers, with a round-trip oracle.

The OSS-Fuzz harness for isodate (projects/isodate/fuzz_parse.py) fuzzes
parse_date only and only looks for crashes. This one:

1. picks one of parse_date, parse_time, parse_datetime, parse_duration;
2. treats ISO8601Error and ValueError as the documented "bad input" errors
   (the same two the OSS-Fuzz harness accepts) and lets any other exception
   surface as a finding;
3. for every input that parses, formats the value back to text and parses
   that again. The second parse must give an equal value. A format that
   parses to a different value means the parser or the formatter is wrong.

The formats used for the round trip keep microseconds (".%f"); isodate's
default time formats drop them, which is documented and not a bug.
"""

import os
import sys

import atheris

with atheris.instrument_imports():
    import isodate

ALLOWED = (isodate.ISO8601Error, ValueError)

# Already-known findings, skipped so a run can look for new ones.
# parse_duration leaks OverflowError for a huge field ("PT9999...S"); reported
# upstream as gweis/isodate#107 (fix PR closed unmerged). Set
# ISODATE_FUZZ_STRICT=1 to report it again.
# parse_time/parse_datetime accept a UTC offset of 24 hours or more
# ("12:35-58") and return a value whose utcoffset() raises ValueError;
# reported upstream as gweis/isodate#122 (open PR). Same switch.
# parse_date does not range-check an ordinal day: "2024-367" becomes
# 2025-01-01, and near year 9999 ("9999938") it overflows with OverflowError;
# fixed by open PR gweis/isodate#128. Same switch.
# duration_isoformat prints a year or month count in scientific notation when
# it has 29+ digits ("P1.000...E+28M", also rounded) or is below 1e-6
# ("P1E-7Y"), and parse_duration rejects both. Found by this harness; not
# reported upstream as of 2026-12-16 (findings/README.md).
STRICT = os.environ.get("ISODATE_FUZZ_STRICT") == "1"
KNOWN = () if STRICT else (OverflowError,)

TIME_FMT = "%H:%M:%S.%f%Z"
DATETIME_FMT = "%Y-%m-%dT%H:%M:%S.%f%Z"

PARSERS = (
    ("date", isodate.parse_date, lambda v: isodate.date_isoformat(v)),
    ("time", isodate.parse_time, lambda v: isodate.time_isoformat(v, TIME_FMT)),
    ("datetime", isodate.parse_datetime, lambda v: isodate.datetime_isoformat(v, DATETIME_FMT)),
    ("duration", isodate.parse_duration, lambda v: isodate.duration_isoformat(v)),
)


class RoundTripMismatch(AssertionError):
    pass


def check(kind, parse, fmt, text):
    try:
        value = parse(text)
    except ALLOWED:
        return
    except KNOWN:
        if kind in ("duration", "date"):
            return
        raise
    if not STRICT and kind in ("time", "datetime"):
        try:
            value.utcoffset()
        except ValueError:
            return  # known: out-of-range offset, gweis/isodate#122
    again_text = fmt(value)
    if not STRICT and kind == "duration" and ("E+" in again_text or "E-" in again_text):
        return  # found by this harness, see findings/README.md
    try:
        again = parse(again_text)
    except ALLOWED as e:
        raise RoundTripMismatch(
            f"{kind}: {text!r} -> {value!r} -> {again_text!r}, which no longer parses: {type(e).__name__}: {e}"
        ) from e
    if again != value:
        raise RoundTripMismatch(
            f"{kind}: {text!r} -> {value!r} -> {again_text!r} -> {again!r}"
        )


def TestOneInput(data: bytes) -> None:
    # Byte 0 picks the parser; the rest is the text. Plain bytes (rather than
    # FuzzedDataProvider) keep seed files readable: b"\x03P1Y2M" is a duration.
    if not data:
        return
    kind, parse, fmt = PARSERS[data[0] % len(PARSERS)]
    text = data[1:65].decode("utf-8", errors="replace")
    check(kind, parse, fmt, text)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()

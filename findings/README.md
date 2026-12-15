# Findings

Each file here is a raw fuzzer input: byte 0 picks the parser
(0 date, 1 time, 2 datetime, 3 duration), and the rest is the text.
Replay one with `ISODATE_FUZZ_STRICT=1 .venv/bin/python fuzz_isodate_roundtrip.py findings/<file>`.
All found on isodate 0.7.2 (latest on PyPI), Python 3.11, atheris 3.0.0, 16 Dec 2026.

| File | Input | What happens | Status upstream |
|---|---|---|---|
| `known-overflow-parse_duration` | `PT5555…550.5S` | `parse_duration` raises `OverflowError` instead of `ISO8601Error` | Reported, fix in gweis/isodate#107 (closed without merging) |
| `known-offset-out-of-range` | `12:35-58` | `parse_time` accepts a −58 h offset and returns a `time` whose `utcoffset()`, `isoformat()` and `==` raise `ValueError` | Open PR gweis/isodate#122 |
| `known-ordinal-day-overflow` | `9999938` | `parse_date` doesn't range-check the ordinal day: `2024-367` silently becomes 2025-01-01; near year 9999 it overflows | Open PR gweis/isodate#128 rejects invalid date components (its issue, #125, is about month 00; I haven't checked that it covers ordinal days) |
| `new-duration-isoformat-scientific` | `P4444…441M3DT86S` | Round trip fails: formatted as `P4.444…E+54M3DT1M26S` | **Not reported** (searched open and closed issues and PRs) |
| `new-duration-isoformat-scientific-small` | `-P0.000000009951…Y` | Round trip fails: formatted as `-P9.951…E-9Y` | **Not reported** (same bug) |

## The new bug: `duration_isoformat` writes scientific notation

```python
>>> import isodate
>>> isodate.duration_isoformat(isodate.parse_duration("P12345678901234567890123456789M"))
'P1.234567890123456789012345679E+28M'
>>> isodate.duration_isoformat(isodate.parse_duration("P0.0000001Y"))
'P1E-7Y'
>>> isodate.parse_duration("P1E-7Y")
isodate.isoerror.ISO8601Error: ISO 8601 time designator 'T' missing. Unable to parse datetime string '1E-7Y'
```

Cause (isodate 0.7.2, `src/isodate/isostrf.py`, `_strfduration`): years and
months are `Decimal`s and are written with `"%sY" % abs(tdt.years)`.

- `abs()` on a `Decimal` rounds to the context precision (28 digits), so a
  29-digit count is rounded and printed with an exponent.
- `str()` of a `Decimal` below 1e-6 uses an exponent even without `abs()`.

`f"{tdt.years.copy_abs():f}Y"` (and the same for months) writes the exact
digits in fixed point for both: `copy_abs()` doesn't round, and the `f` format
never uses an exponent. (The obvious `format(..., "f")` doesn't work there:
`_strfduration` has a parameter named `format` that hides the built-in.)
Checked by patching a copy of isodate 0.7.2: both `new-*` inputs then
round-trip (the three `known-*` inputs still fail, as they are different bugs). Not run
against isodate's own test suite.

Severity is low: 29-digit month counts and sub-1e-6 years are unusual. But the
formatter produces text that isn't ISO 8601 and that isodate's own parser
rejects, and for large values it changes the number.

### Ready-to-paste issue for gweis/isodate (optional; not filed)

> **duration_isoformat writes years/months in scientific notation, which parse_duration rejects**
>
> With isodate 0.7.2:
>
> ```python
> >>> isodate.duration_isoformat(isodate.parse_duration("P12345678901234567890123456789M"))
> 'P1.234567890123456789012345679E+28M'
> >>> isodate.duration_isoformat(isodate.parse_duration("P0.0000001Y"))
> 'P1E-7Y'
> ```
>
> Neither output is ISO 8601, and `parse_duration` rejects both. The first has also lost its last digits (…789 became …79).
>
> `_strfduration` in `isostrf.py` formats `abs(tdt.years)` and `abs(tdt.months)` with `%s`. `abs()` on a `Decimal` rounds to the context's 28 digits, and `str()` of a `Decimal` below 1e-6 uses an exponent. `f"{tdt.years.copy_abs():f}Y"` (and the same for months) keeps the exact digits in fixed point. (`format()` can't be used directly there, because the function's `format` parameter hides the built-in.)
>
> Found with a round-trip fuzz harness (parse, format, parse again).
>
> I used Claude Code to help find and write this up; I reviewed it and reproduced it myself.

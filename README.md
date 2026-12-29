# oss-crs-atheris-poc

A hand-written [Atheris](https://github.com/google/atheris) harness for
[isodate](https://github.com/gweis/isodate), a small pure-Python ISO 8601
parser that is in OSS-Fuzz, plus a design note on how a CRS inside
[OSS-CRS](https://github.com/ossf/oss-crs) could write, refine and validate
harnesses like it. I wrote the harness by hand first, to learn what an agent
would have to get right.

## What's here

| Path | What |
|---|---|
| `fuzz_isodate_roundtrip.py` | The harness |
| `seeds/`, `isodate.dict` | 22 readable seed inputs and a token dictionary |
| `findings/` | Inputs the fuzzer found, and what each one is (`findings/README.md`) |
| `tests/test_harness.py` | Replays seeds and findings (28 tests) |
| `runs/` | libFuzzer logs of the five runs |
| `DESIGN.md` | One-page design note for a harness-generating CRS |
| `survey/` | The same idea on 17 more projects: what result checks find, and how often they are wrong |

## The harness, compared with OSS-Fuzz's

OSS-Fuzz's `projects/isodate/fuzz_parse.py` calls `parse_date` and ignores
`ISO8601Error` and `ValueError`. This harness:

- calls all four parsers: `parse_date`, `parse_time`, `parse_datetime`, `parse_duration`;
- still treats only `ISO8601Error` and `ValueError` as expected errors;
- formats every parsed value and parses it again; the two values must be equal.
  Times use formats with `.%f`, because isodate's default formats drop
  microseconds on purpose.

Byte 0 of an input picks the parser; the rest is the text. Seeds stay readable
(`\x03P1Y2M3DT4H5M6S` is a duration).

## Results

Five runs, about 45 seconds of fuzzing in total (each run stopped at its first
finding; runs 4 and 5 took 16 s and 27 s by libFuzzer's final stats, runs 1–3
under a second each, at most 66k executions): 5 inputs, 4 distinct bugs.
Three are in code the OSS-Fuzz harness doesn't call. The fourth, the ordinal-day
`OverflowError`, is in `parse_date`, which it does call; it would show there as a crash.

- 3 already known upstream: `OverflowError` from `parse_duration` (#107),
  out-of-range UTC offsets accepted (#122), ordinal days not range-checked (open PR #128 rejects invalid date components).
- 1 not reported anywhere I could find: `duration_isoformat` writes years or
  months in scientific notation (`P1E-7Y`, `P1.000…E+28M`), which isodate's own
  parser rejects. Found only because of the round-trip oracle.

Known bugs are skipped by default so a run can look for new ones;
`ISODATE_FUZZ_STRICT=1` reports them again.

## Does this work on other projects?

I tried one result check each on 17 more Python projects in OSS-Fuzz. Five of them hit
a real bug that the project already knows about, and four of those five are wrong
results that a crash-only harness can't see. Six gave nothing but false alarms.
Feeding each check the strings from the project's own tests caught four of those six
in seconds, without any fuzzing. Details in [`survey/`](survey/README.md).

## Run it

```bash
uv venv -p 3.11 .venv
uv pip install -p .venv -r requirements.txt
mkdir -p corpus artifacts
.venv/bin/python fuzz_isodate_roundtrip.py corpus seeds -dict=isodate.dict \
    -max_total_time=300 -artifact_prefix=artifacts/
.venv/bin/python -m pytest -q tests
```

Atheris 3.0.0 built and ran on Python 3.11 (Linux x86_64). Versions are pinned
in `requirements.txt`.

## License

Apache-2.0.

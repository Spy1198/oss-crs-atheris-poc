# Design note: a CRS that writes and refines Atheris harnesses for Python parsers

Status: proposal sketch, based on one hand-written harness (this repo). Nothing here is built.

## What exists today

- OSS-CRS already has a harness-generation CRS, `crs-harness-gen-claude-code`
  (`type: harness-gen`). Its `crs.yaml` supports `c`, `c++` and `jvm`. Its agent
  edits the fuzz project, validates with `libCRS build-project`, and treats
  **"the build passes"** as success before `libCRS submit-harness`.
- `python` is a valid `supported_target.language` in `crs.yaml`. OSS-Fuzz builds
  Python harnesses with `compile_python_fuzzer` on `base-builder-python`, which
  packages them as libFuzzer-compatible binaries in `$OUT`.

## What one hand-written harness taught me

Target: isodate (pure Python, in OSS-Fuzz). The OSS-Fuzz harness fuzzes
`parse_date` only and checks only for crashes. Mine fuzzes all four parsers,
allows only the two documented exceptions, and adds a round trip
(parse, format, parse again, compare). In about 45 s of fuzzing it found 5
inputs in 4 distinct bugs (`findings/README.md`):

1. **Three of the four bugs were in code the existing harness never calls.** Here, covering
   more of the API mattered more than fuzzing for longer.
2. **Two of the five are wrong *values*, not crashes** (round-trip failures).
   A crash-only harness can't see them. The oracle is where the new bug came from.
3. **A naive oracle gives false alarms.** isodate's default time format drops
   microseconds on purpose; a round trip with the default format "fails" on
   valid input. I had to read the formatter to choose formats that keep them.
4. **Most findings were already known** (3 of 4 bugs have upstream PRs). Without a
   known-bug list the fuzzer stops at the same bug every run.

So "build passes" is the wrong acceptance test for a Python harness. The
build almost always passes; what fails is the harness's *assumptions*.

## Proposed CRS (`crs-harness-gen-atheris`)

**crs.yaml.** `type: [harness-gen]`; `supported_target.language: [python]`,
`fuzzing_engine: [libfuzzer]`; one `target_build_phase` step on
`base-builder-python` with `outputs: [build, src]`; one `crs_run_phase`
module for the agent; `required_llms` for the model; budget from the compose
file's `llm_budget` (forwarded to LiteLLM as `max_budget`).

**Loop, per target, inside the run phase:**

1. **Survey.** `libCRS download-build-output build /out` and `... src`.
   List the package's public parse/load/decode functions and the existing
   `fuzz_*.py`. Pick up to 3 entry points that no harness calls.
2. **Write.** For each, a harness with (a) an allowed-exception list taken from
   the target's own `raise` statements and docstrings, not guessed, and (b) an
   inverse-function oracle if the API has one (`dumps`/`loads`, `format`/`parse`).
3. **Validate in gates, cheapest first.** Each gate's failure goes back to the
   agent with its evidence.
   - G1 build: `libCRS build-project --fuzz-proj-dir ... --response-dir ...`; read `retcode`.
   - G2 seeds don't fail: replay the seed corpus through the new harness
     (`libCRS run-pov <seed> ... --rebuild-id N` per seed). A seed that "crashes"
     usually means the oracle or the exception list is wrong, not the target. This is
     the gate that would have caught my microseconds mistake. I have since measured
     a version of it on 17 projects, with the strings from each project's own tests as
     seeds: it caught 4 of the 6 checks that gave only false alarms ([survey](survey/README.md)).
   - G3 short fuzz smoke: N seconds; classify each crash as harness bug, known
     target bug (read-only search of the upstream tracker plus a local known list),
     or candidate. Known ones go into the harness's skip list so fuzzing continues.
   - G4 adds coverage over the existing harnesses. I don't see a coverage
     endpoint in libCRS today; this needs one, or a Python coverage run in the
     builder sidecar. Open question.
4. **Submit.** `libCRS submit-harness --fuzz-proj-dir ...` for harnesses that pass
   G1–G3. A candidate bug with a minimal reproducer goes out as `bug-candidate`
   (`libCRS submit bug-candidate ...`), noting whether it is already known.

**Budgets.** LLM: `llm_budget` per run. Time: the run's `--timeout` plus a
per-harness cap on refine rounds (e.g. 3). Fuzzing: G3 is seconds per harness;
long fuzzing is left to bug-finding CRSs that fetch the submitted harness.

## Risks and open questions

- **Who fuzzes a Python harness afterwards?** `crs-libfuzzer` declares only `c`.
  Running Python targets needs a runner that supports them, or a change there.
- **Seeds.** The harness's seeds must reach the fuzzer at startup. In my Phase 2
  run, seeds delivered via `--seed-dir` reached crs-libfuzzer's corpus
  directory but libFuzzer logged `0 seed inputs`, because the background
  `register-fetch-dir` races the fuzzer start. A generated harness would hit the same race.
- **Over-strict oracles waste maintainer time.** Every candidate needs the
  reproducer, the exact formatter/format used, and the reason the behaviour
  isn't documented, before anyone sees it.

## How I'd measure it

On 10–20 pure-Python OSS-Fuzz projects: new entry points covered, line coverage
over the existing harnesses, candidates per CPU-hour, and the share of
candidates a human confirms as real *and* unknown (the false-alarm rate).

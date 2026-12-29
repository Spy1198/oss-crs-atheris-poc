# Do result checks find bugs that crash-only harnesses miss?

Most Python harnesses in OSS-Fuzz can only find crashes. I wanted to know what
happens when a harness also checks the result, and how often such a check is wrong.

## What OSS-Fuzz's Python harnesses check today

On 27 December 2026 (commit `fde89ca`), OSS-Fuzz had 1,421 projects, 283 of them
Python. 242 of those keep harness files in OSS-Fuzz itself, 393 files in total.

- 361 of the 393 files (92%) have no assertion and raise no error of their own,
  so they can only report crashes.
- In 214 of the 242 projects, no harness checks a result.

`classify_oss_fuzz.py` does the counting, and `results/harnesses.csv` has the full
list. It doesn't see harnesses that projects keep in their own repositories.

## Seventeen harnesses that do check results

I picked 17 Python projects in OSS-Fuzz that read and write text, and wrote one
check for each (`checks.py`). Most write a parsed value back and parse it again,
and the two values must be equal. Each check ran three times for 95 seconds,
69 million executions in total.

| What came out | Projects |
|---|---|
| A real bug that the project already knows about | cssselect, hyperlink, parse, pendulum, tomlkit |
| Only false alarms: my check was wrong, or the behaviour is documented or harmless | arrow, babel, croniter, idna, sqlparse, tinycss2 |
| Odd results that I haven't confirmed | dnspython, httpx, mdurl, urllib3 |
| No failures | netaddr, packaging |

The real bugs:

| Project | What goes wrong | Found in | Upstream |
|---|---|---|---|
| cssselect 1.6.0 | `a > *\|b` is written back as `a > \|b`, which matches different elements | 2 of 3 runs | Fixed in scrapy/cssselect#204, after 1.6.0 |
| tomlkit 0.15.3 | `[[x]]`, `[[y]]`, `[[x]]` is written back in a different order | 2 of 3 runs | python-poetry/tomlkit#601 |
| parse 1.22.4 | `{:,.2f}` can't read back what `format` wrote | 3 of 3 runs | r1chardj0n3s/parse#269 |
| hyperlink 21.0.0 | Normalizing `http://a.b/%2e%2e/c` twice gives a different URL than normalizing it once | 1 of 3 runs | python-hyper/hyperlink#195, #215 |
| pendulum 3.3.0 | `parse("2007-12-13/14:30")` raises `TypeError` instead of `ParserError` | 3 of 3 runs | python-pendulum/pendulum#954, #982 |

Only the pendulum bug raises an error. The other four are wrong results, so a
crash-only harness can't report them. OSS-Fuzz's harnesses already parse input
with cssselect, tomlkit and parse, but they never look at what comes out.

None of the five is new. A tool that reports bugs like these has to search the
project's issues and pull requests first.

## Catching wrong checks before fuzzing

Six of the 17 checks gave nothing but false alarms, so the hard part is not
writing a check but knowing that it is right. `checks.py replay` is a cheap
filter: it feeds a check every string in the project's own test files. It needs
no fuzzing and no model, and all 17 projects together took 5 seconds.

- It caught 4 of the 6 checks that gave only false alarms: arrow, croniter, idna
  and sqlparse. It missed babel and tinycss2.
- A failure here doesn't prove that the check is wrong. tomlkit's own tests
  contain the reordering bug. It means that someone should look before fuzzing.

## Limits

- I chose the 17 projects. They are not a random sample.
- The checks are first drafts, and I didn't correct them after seeing the results.
- The failures were sorted by reading one or two examples of each kind. Claude did
  most of that, so a real bug may still hide among the false alarms.
- "Real" here means that the project fixed it or has an open pull request for it.

## Run it

```bash
uv venv -p 3.12 .venv
uv pip install -p .venv -r survey/requirements.txt
PYTHON=$PWD/.venv/bin/python SEED=1 sh survey/run.sh
```

Set `CHECKOUTS` to a folder with one checkout per project, at the version in
`requirements.txt`, to run the replay as well. My three runs used seeds 1, 2 and 3.
Fuzzing also depends on timing, so your runs will find a different mix.

`results/` has the numbers behind this page:

| File | What |
|---|---|
| `harnesses.csv` | Each OSS-Fuzz Python harness file, and whether it checks results |
| `fuzz_runs.csv` | Executions per run |
| `fuzz_failures.csv` | Each kind of failure, with its shortest input |
| `replay.csv` | What the project's own test strings triggered |

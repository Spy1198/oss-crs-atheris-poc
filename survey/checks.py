"""Seventeen fuzz checks that look at results, not only at crashes.

Each check takes a text, runs one property of the library on it (mostly
"write it back and read it again") and reports every way the property fails.
A failure is recorded and fuzzing goes on, so one run can report several kinds.

    python checks.py fuzz cssselect CORPUS_DIR -max_total_time=95
    python checks.py replay cssselect PROJECT_CHECKOUT

`fuzz` runs the check under Atheris. `replay` needs no fuzzing: it feeds the
check every string literal in the project's own test files.

These are first drafts on purpose. I did not correct a check after seeing what
it reported, because how often a first draft is wrong is what I wanted to know.
"""

import ast
import datetime as dt
import decimal
import json
import os
import pathlib
import re
import signal
import sys
import tomllib
import traceback
import warnings

warnings.filterwarnings("ignore")

MAX_TEXT = 200
KEEP_PER_KIND = 4
UTC = dt.UTC


def aware(value):
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# ---------------------------------------------------------------- the checks


def check_tomlkit(text, report):
    import tomlkit

    try:
        expected = tomllib.loads(text)
        valid = True
    except (ValueError, RecursionError):
        valid = False
    try:
        doc = tomlkit.parse(text)
    except tomlkit.exceptions.TOMLKitError as err:
        if valid:
            report(f"rejects-valid:{type(err).__name__}", err)
        return
    if doc.as_string() != text:
        report("text-changes", doc.as_string())
    if not valid:
        report("accepts-invalid", doc.unwrap())
    elif repr(doc.unwrap()) != repr(expected):
        report("value-differs-from-tomllib", (doc.unwrap(), expected))


def check_packaging(text, report):
    from packaging import markers, requirements, specifiers, version

    kinds = (
        ("version", version.Version, version.InvalidVersion),
        ("specifier", specifiers.SpecifierSet, specifiers.InvalidSpecifier),
        ("requirement", requirements.Requirement, requirements.InvalidRequirement),
        ("marker", markers.Marker, markers.InvalidMarker),
    )
    for name, cls, invalid in kinds:
        try:
            first = cls(text)
        except invalid:
            continue
        try:
            second = cls(str(first))
        except invalid as err:
            report(f"{name}-text-not-readable", (str(first), err))
            continue
        if second != first or str(second) != str(first):
            report(f"{name}-changes", (str(first), str(second)))


def check_hyperlink(text, report):
    import hyperlink

    try:
        url = hyperlink.URL.from_text(text)
    except (ValueError, TypeError):
        return
    try:
        again = hyperlink.URL.from_text(url.to_text())
    except (ValueError, TypeError) as err:
        report("text-not-readable", (url.to_text(), err))
        return
    if again != url:
        report("url-changes", (url, again))
    once = url.normalize()
    if once.normalize() != once:
        report("normalize-not-stable", (once, once.normalize()))


def check_sqlparse(text, report):
    import sqlparse

    try:
        statements = sqlparse.parse(text)
    except sqlparse.exceptions.SQLParseError:
        return
    joined = "".join(str(s) for s in statements)
    if joined != text:
        report("text-changes", joined)


def check_croniter(text, report):
    import croniter

    base = dt.datetime(2026, 2, 27, 23, 59, 30)
    errors = (croniter.CroniterError, ValueError, KeyError)
    try:
        after = croniter.croniter(text, base).get_next(dt.datetime)
    except errors:
        return
    if after <= base:
        report("next-not-later", after)
    try:
        if not croniter.croniter.match(text, after):
            report("next-does-not-match", after)
        before = croniter.croniter(text, after).get_prev(dt.datetime)
        if before >= after:
            report("prev-not-earlier", (after, before))
        if before > base:
            report("skipped-a-time", (base, before, after))
        again = croniter.croniter(text, before).get_next(dt.datetime)
        if again != after:
            report("prev-then-next-differs", (before, again, after))
    except errors as err:
        report(f"second-call:{type(err).__name__}", err)


def check_dnspython(text, report):
    import dns.exception
    import dns.name
    import dns.rdata
    import dns.rdatatype

    errors = (dns.exception.DNSException, ValueError)
    try:
        name = dns.name.from_text(text)
    except errors:
        name = None
    if name is not None:
        try:
            if dns.name.from_text(name.to_text()) != name:
                report("name-changes", (name, name.to_text()))
        except errors as err:
            report("name-text-not-readable", (name.to_text(), err))

    type_text, _, rest = text.partition(" ")
    try:
        rdtype = dns.rdatatype.from_text(type_text)
        rdata = dns.rdata.from_text("IN", rdtype, rest)
    except errors:
        return
    label = type_text.upper()
    try:
        again = dns.rdata.from_text("IN", rdtype, rdata.to_text())
    except errors as err:
        report(f"record-text-not-readable:{label}", (rdata.to_text(), err))
        return
    if again != rdata:
        report(f"record-changes:{label}", (rdata.to_text(), again.to_text()))
    wire = rdata.to_digestable()
    if dns.rdata.from_wire("IN", rdtype, wire, 0, len(wire)).to_digestable() != wire:
        report(f"record-wire-changes:{label}", rdata)


def check_netaddr(text, report):
    import netaddr

    for cls in (netaddr.IPNetwork, netaddr.IPAddress, netaddr.EUI, netaddr.IPGlob):
        try:
            first = cls(text)
        except (netaddr.AddrFormatError, ValueError, TypeError, NotImplementedError):
            continue
        try:
            second = cls(str(first))
        except Exception as err:
            report(f"{cls.__name__}-text-not-readable", (str(first), err))
            continue
        if second != first:
            report(f"{cls.__name__}-changes", (first, second))


def check_tinycss2(text, report):
    import tinycss2

    first = tinycss2.parse_component_value_list(text)
    written = tinycss2.serialize(first)
    second = tinycss2.parse_component_value_list(written)
    if tinycss2.serialize(second) != written:
        report("text-not-stable", (written, tinycss2.serialize(second)))
    names = [[type(token).__name__ for token in tokens] for tokens in (first, second)]
    if names[0] != names[1]:
        report("tokens-change", (*names, written))


def check_cssselect(text, report):
    import cssselect

    try:
        selectors = cssselect.parse(text)
    except cssselect.SelectorError:
        return
    for selector in selectors:
        written = selector.canonical()
        try:
            again = cssselect.parse(written)
        except cssselect.SelectorError as err:
            report("canonical-not-readable", (written, err))
            continue
        if [s.canonical() for s in again] != [written]:
            report("canonical-not-stable", (written, [s.canonical() for s in again]))
        elif again[0].specificity() != selector.specificity():
            report("specificity-changes", (written, selector.specificity(), again[0].specificity()))


BABEL_LOCALES = "en_US de_DE fr_FR hi_IN ar_EG sv_SE de_CH pt_BR ja_JP fa_IR".split()


def check_babel(text, report):
    import babel
    import babel.numbers

    locale = BABEL_LOCALES[len(text) % len(BABEL_LOCALES)]
    try:
        number = decimal.Decimal(text)
    except decimal.InvalidOperation:
        number = None
    if (
        number is not None
        and number.is_finite()
        and -12 < number.adjusted() < 20
        and number.as_tuple().exponent > -12
    ):
        written = babel.numbers.format_decimal(number, locale=locale, decimal_quantization=False)
        for strict in (False, True):
            try:
                again = babel.numbers.parse_decimal(written, locale=locale, strict=strict)
            except babel.numbers.NumberFormatError as err:
                report("number-not-readable", (locale, strict, written, err))
                continue
            if again != number:
                report("number-changes", (locale, strict, written, again))
    try:
        parsed = babel.Locale.parse(text)
    except (ValueError, TypeError, babel.UnknownLocaleError):
        return
    if babel.Locale.parse(str(parsed)) != parsed:
        report("locale-changes", (parsed, str(parsed)))


def check_mdurl(text, report):
    import mdurl

    written = mdurl.format(mdurl.parse(text))
    again = mdurl.format(mdurl.parse(written))
    if again != written:
        report("format-not-stable", (written, again))
    encoded = mdurl.encode(text)
    if mdurl.encode(encoded) != encoded:
        report("encode-not-stable", (encoded, mdurl.encode(encoded)))


PARSE_VALUES = [0, 5, -5, 1234567, -1234567, 0.5, -0.25, 1e10, 1.5e-7, "ab", "a b", " x", ""]


def check_parse(text, report):
    """parse() is described as the opposite of format(), so format first."""
    import parse

    if any(int(n) > 999 for n in re.findall(r"[0-9]+", text)):
        return  # format() itself would build a string of that length
    template = "<{:" + text + "}>"
    for value in PARSE_VALUES:
        try:
            written = template.format(value)
        except (ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError):
            continue
        try:
            found = parse.parse(template, written)
        except (ValueError, NotImplementedError, parse.RepeatedNameError):
            continue
        if found is None:
            report(f"does-not-match-own-format:{text[-1:]}", (template, value, written))
        elif isinstance(value, str) and str(found[0]).strip() != value.strip():
            report("text-value-changes", (template, value, written, found[0]))
        elif (
            isinstance(value, int)
            and isinstance(found[0], (int, float))
            and text[-1:] in tuple("dfn")
            and found[0] != value
        ):
            report("number-value-changes", (template, value, written, found[0]))


def check_urllib3(text, report):
    from urllib3.exceptions import LocationParseError
    from urllib3.util.url import parse_url

    try:
        first = parse_url(text)
    except LocationParseError:
        return
    try:
        second = parse_url(first.url)
    except LocationParseError as err:
        report("url-not-readable", (first.url, err))
        return
    if second != first:
        report("url-changes", (first, second))


def check_httpx(text, report):
    import httpx

    try:
        first = httpx.URL(text)
    except httpx.InvalidURL:
        return
    try:
        second = httpx.URL(str(first))
    except httpx.InvalidURL as err:
        report("url-not-readable", (str(first), err))
        return
    if second != first:
        report("url-changes", (str(first), str(second)))


def check_arrow(text, report):
    import arrow

    try:
        first = arrow.get(text)
    except (arrow.parser.ParserError, ValueError, OverflowError):
        return
    if arrow.get(first.isoformat()) != first:
        report("time-changes", first)
    try:
        expected = aware(dt.datetime.fromisoformat(text))
    except ValueError:
        return
    if first.datetime != expected:
        report("differs-from-stdlib", (first.isoformat(), expected.isoformat()))


def check_pendulum(text, report):
    import pendulum

    try:
        first = pendulum.parse(text, exact=True)
    except (pendulum.parsing.exceptions.ParserError, ValueError, OverflowError):
        return
    if not isinstance(first, pendulum.DateTime):
        return
    if pendulum.parse(first.isoformat()) != first:
        report("time-changes", first)
    try:
        expected = aware(dt.datetime.fromisoformat(text))
    except ValueError:
        return
    if first != expected:
        report("differs-from-stdlib", (first.isoformat(), expected.isoformat()))


def check_idna(text, report):
    import idna

    try:
        encoded = idna.encode(text)
    except (idna.IDNAError, UnicodeError):
        return
    try:
        decoded = idna.decode(encoded)
    except (idna.IDNAError, UnicodeError) as err:
        report("encoded-not-readable", (encoded, err))
        return
    if idna.encode(decoded) != encoded:
        report("name-changes", (encoded, decoded, idna.encode(decoded)))


CHECKS = {name[len("check_") :]: func for name, func in globals().items() if name.startswith("check_")}
MODULES = {"dnspython": ("dns.name", "dns.rdata", "dns.rdatatype"), "babel": ("babel", "babel.numbers")}


# ------------------------------------------------------------ running a check


class Report:
    """Counts every failure and keeps the first few of each kind."""

    def __init__(self, path):
        self.path = path
        self.counts = {}
        self.text = ""

    def __call__(self, kind, detail):
        self.counts[kind] = self.counts.get(kind, 0) + 1
        if self.counts[kind] <= KEEP_PER_KIND:
            row = {"kind": kind, "input": self.text, "detail": str(detail)[:400]}
            with open(self.path, "a", encoding="utf-8") as out:
                out.write(json.dumps(row) + "\n")


def run_one(name, text, report):
    report.text = text
    try:
        CHECKS[name](text, report)
    except RecursionError:
        pass
    except Exception as err:  # an exception the library doesn't document is a finding too
        frame = traceback.extract_tb(err.__traceback__)[-1]
        report(f"exception:{type(err).__name__}:{os.path.basename(frame.filename)}:{frame.name}", repr(err))


def fuzz(name, out, corpus, libfuzzer_args):
    import atheris

    folder = pathlib.Path(corpus)
    folder.mkdir(parents=True, exist_ok=True)
    seeds = json.loads(pathlib.Path(__file__).with_name("seeds.json").read_text(encoding="utf-8"))
    for number, seed in enumerate(seeds[name]):
        (folder / f"seed-{number:02}").write_text(seed, encoding="utf-8")

    with atheris.instrument_imports():
        for module in MODULES.get(name, (name,)):
            __import__(module)
    report = Report(out)

    def test_one_input(data):
        run_one(name, data.decode("utf-8", "ignore")[:MAX_TEXT], report)

    atheris.Setup([sys.argv[0], corpus, *libfuzzer_args], test_one_input)
    atheris.Fuzz()


def test_strings(checkout):
    """Every string literal of up to MAX_TEXT characters in the project's test files."""
    root = pathlib.Path(checkout)
    found = {}
    for path in sorted(root.rglob("*.py")):
        folders = path.relative_to(root).parts[:-1]
        if not ({"test", "tests"} & set(folders) or path.name.startswith("test")):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant):
                value = node.value.decode("utf-8", "ignore") if isinstance(node.value, bytes) else node.value
                if isinstance(value, str) and 0 < len(value) <= MAX_TEXT:
                    found[value.encode("utf-8", "ignore").decode()] = None
    return list(found)


def replay(name, out, checkout):
    report = Report(out)
    strings = test_strings(checkout)

    def too_slow(*_):
        raise TimeoutError

    signal.signal(signal.SIGALRM, too_slow)
    for text in strings:
        signal.alarm(5)
        run_one(name, text, report)
        signal.alarm(0)
    print(json.dumps({"project": name, "test_strings": len(strings), "failures": report.counts}))


def main():
    mode, name, *rest = sys.argv[1:]
    results = pathlib.Path(os.environ.get("RESULTS", "results"))
    results.mkdir(exist_ok=True)
    out = results / f"{mode}-{name}.jsonl"
    out.unlink(missing_ok=True)
    if mode == "fuzz":
        fuzz(name, out, rest[0], rest[1:])
    elif mode == "replay":
        replay(name, out, rest[0])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()

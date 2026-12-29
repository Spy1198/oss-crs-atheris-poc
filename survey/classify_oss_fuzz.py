"""Do the Python fuzz harnesses kept inside OSS-Fuzz check results, or only crashes?

    git clone --depth 1 https://github.com/google/oss-fuzz
    python classify_oss_fuzz.py oss-fuzz > harnesses.csv

A harness counts as checking results if it has an `assert`, calls a unittest
style `assertX` method, or raises an error of its own. Re-raising a caught
error doesn't count, because that error was already a crash.

Only harness files stored in the OSS-Fuzz repository are read. Many projects
keep theirs upstream, so this covers part of the picture.
"""

import ast
import csv
import re
import sys
from collections import Counter
from pathlib import Path


def is_python_project(project_yaml):
    return re.search(r"""^language:\s*['"]?python""", project_yaml, re.MULTILINE) is not None


def is_harness(source):
    return "atheris" in source and re.search(r"atheris\.(Setup|instrument)", source) is not None


def checks_results(source):
    tree = ast.parse(source)
    caught = {node.name for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler)}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            return True
        if isinstance(node, ast.Raise) and node.exc is not None:
            if not (isinstance(node.exc, ast.Name) and node.exc.id in caught):
                return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if re.match(r"assert[A-Z]", node.func.attr):
                return True
    return False


def main():
    projects = Path(sys.argv[1]) / "projects"
    rows = []
    for config in sorted(projects.glob("*/project.yaml")):
        if not is_python_project(config.read_text(errors="replace")):
            continue
        for path in sorted(config.parent.rglob("*.py")):
            source = path.read_text(errors="replace")
            if is_harness(source):
                kind = "checks results" if checks_results(source) else "crashes only"
                rows.append((config.parent.name, path.relative_to(config.parent).as_posix(), kind))

    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("project", "harness", "kind"))
    writer.writerows(rows)

    kinds = Counter(kind for _, _, kind in rows)
    checking = {project for project, _, kind in rows if kind == "checks results"}
    total = {project for project, _, _ in rows}
    print(f"{len(rows)} harnesses in {len(total)} projects: {dict(kinds)}", file=sys.stderr)
    print(f"{len(total - checking)} projects never check a result", file=sys.stderr)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Compile one Sigma rule to one KQL query for ARTEX (detectvalidate.ExecCompiler contract).

stdin   one Sigma rule (YAML, at most 64 KiB)
stdout  one KQL query: "<Table>\\n| where <predicate>"
exit 0  success
exit 2  the rule is invalid or cannot be mapped; the reason is one short line on stderr
other   a failure of this tool (the server shows only "the Sigma compiler failed")

usage: sigma_to_kql.py --mapping FILE

The table, the column names and an optional fixed predicate come ONLY from the mapping file, which the operator
owns (see scripts/detect/mapping.default.json). The rule picks nothing: its logsource must equal one entry of the
mapping, every field of its detection must be listed in that entry, and the query is built here as
"<Table> | where <fixed> and (<compiled predicate>)". A rule cannot name another table, a function, a workspace or
a time range.

Safety: yaml.safe_load semantics (pySigma's loader), no shell, no network (the socket module is disabled here as a
second line of defence; the real boundary is the place this runs, see docs/detection-validation.md), CPU, memory and
file descriptor limits, and only plain messages on stderr (no paths, no tracebacks).

Prohibited imports (defense in depth, NOT remediation of GHSA-w8v5-vhqr-4h9v, #556): before pySigma is imported, an
import block refuses diskcache, pySigma's MITRE data modules (sigma.data.mitre_*) and its validators (sigma.validators,
the only importer of those modules). An attempt, even one that pySigma catches, or a prohibited module already
loaded makes this script exit 3 with "prohibited import refused: <module>" on stderr and no query on stdout. The
vulnerable diskcache 5.6.3 is still installed in the compiler venv; this only enforces at run time what the
sigma-compiler tests check (the script never reaches it).
"""
import json
import re
import resource
import socket
import sys

MAX_INPUT = 64 << 10
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class Invalid(Exception):
    """The rule (or its mapping) is wrong: exit 2 with a short reason."""


# Exit status of a refused prohibited import: a failure of this tool, not of the rule (the server shows "the Sigma
# compiler failed"), and distinct from exit 1 so that an operator can tell it apart in the logs.
EXIT_PROHIBITED_IMPORT = 3


def _prohibited(name):
    # The same set as the import guard of the sigma-compiler tests (detectvalidate/sigma_script_test.go), plus the
    # validators package, the only path from pySigma to sigma.data.mitre_* and therefore to diskcache.
    return (name == "diskcache" or name.startswith("diskcache.") or name.startswith("sigma.data.mitre")
            or name == "sigma.validators" or name.startswith("sigma.validators."))


class ProhibitedImport(ImportError):
    """An import the compiler must never make (see the module docstring): exit 3, never a query."""


class _ImportBlock:
    """A sys.meta_path finder that refuses prohibited imports and remembers every attempt, so that an ImportError
    swallowed by library code still fails the run. Defense in depth for GHSA-w8v5-vhqr-4h9v (#556), not a fix."""

    def __init__(self):
        self.attempts = []

    def find_spec(self, name, path=None, target=None):
        if _prohibited(name):
            self.attempts.append(name)
            raise ProhibitedImport("prohibited import refused: " + name)
        return None

    def check(self):
        """Raises ProhibitedImport if an import was attempted or a prohibited module is loaded by any other means."""
        names = self.attempts + sorted(m for m in sys.modules if _prohibited(m))
        if names:
            raise ProhibitedImport("prohibited import refused: " + ", ".join(dict.fromkeys(names)))


_IMPORT_BLOCK = _ImportBlock()


def _block_prohibited_imports():
    """Installs the import block first in sys.meta_path. Refuses to start if a prohibited module is already loaded."""
    _IMPORT_BLOCK.check()
    if _IMPORT_BLOCK not in sys.meta_path:
        sys.meta_path.insert(0, _IMPORT_BLOCK)


def _limits():
    for res, val in ((resource.RLIMIT_CPU, 10), (resource.RLIMIT_AS, 1 << 30), (resource.RLIMIT_NOFILE, 64),
                     (resource.RLIMIT_CORE, 0)):
        try:
            resource.setrlimit(res, (val, val))
        except (ValueError, OSError):
            pass


def _no_network():
    def refuse(*_a, **_k):
        raise OSError("network access is disabled")

    socket.socket = refuse
    socket.create_connection = refuse
    socket.getaddrinfo = refuse


def load_mapping(path):
    with open(path, "rb") as fh:
        data = json.loads(fh.read(1 << 20))
    entries = data.get("logsources")
    if not isinstance(entries, list) or not entries:
        raise SystemExit(1)
    for e in entries:
        if not (isinstance(e.get("match"), dict) and IDENT.match(str(e.get("table", "")))
                and isinstance(e.get("fields"), dict)):
            raise SystemExit(1)
    return entries


def collect_fields(rule):
    out = []

    def walk(d):
        for it in getattr(d, "detection_items", []):
            if hasattr(it, "detection_items"):
                walk(it)
            elif it.field is None:
                raise Invalid("keyword (field-less) detections are not supported")
            else:
                out.append(it.field)

    for d in rule.detection.detections.values():
        walk(d)
    return out


def main():
    _block_prohibited_imports()
    _limits()
    _no_network()
    if len(sys.argv) != 3 or sys.argv[1] != "--mapping":
        sys.stderr.write("usage: sigma_to_kql.py --mapping FILE\n")
        return 1
    entries = load_mapping(sys.argv[2])
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise Invalid("the rule is too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Invalid("the rule is not valid UTF-8")
    # Imported late: the limits above apply to the import too.
    from sigma.backends.kusto import KustoBackend
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation

    try:
        coll = SigmaCollection.from_yaml(text)
    except SigmaError as e:
        raise Invalid("the rule does not parse: " + type(e).__name__)
    except Exception:
        raise Invalid("the rule does not parse")
    if len(coll.rules) != 1:
        raise Invalid("exactly one rule is expected")
    rule = coll.rules[0]
    ls = {k: v for k, v in (("category", rule.logsource.category), ("product", rule.logsource.product),
                            ("service", rule.logsource.service)) if v}
    entry = next((e for e in entries if e["match"] == ls), None)
    if entry is None:
        raise Invalid("no table mapping is configured for this log source")
    fields = collect_fields(rule)
    for f in fields:
        if f not in entry["fields"]:
            raise Invalid("the field " + re.sub(r"[^A-Za-z0-9_.-]", "?", f)[:60] + " is not mapped for this log source")
    pipeline = ProcessingPipeline(items=[ProcessingItem(identifier="artex_fields",
                                                        transformation=FieldMappingTransformation(entry["fields"]))])
    try:
        queries = KustoBackend(pipeline).convert(coll)
    except SigmaError as e:
        raise Invalid("the rule cannot be compiled: " + type(e).__name__)
    if len(queries) != 1 or not isinstance(queries[0], str) or not queries[0].strip():
        raise Invalid("the rule produced no single query")
    _IMPORT_BLOCK.check()  # an attempt that pySigma caught still fails the run, before any output
    predicate = " ".join(queries[0].split())
    fixed = str(entry.get("where", "")).strip()
    where = "(" + predicate + ")" if not fixed else fixed + " and (" + predicate + ")"
    sys.stdout.write(entry["table"] + "\n| where " + where + "\n")
    return 0


def _run():
    """Runs main() and maps the outcome to the exit status of the contract. A prohibited import attempt wins over
    every other outcome (pySigma may have turned the refusal into a parse error or another exception)."""
    try:
        code = main()
    except BaseException as e:  # Invalid, SystemExit or any other failure
        if _IMPORT_BLOCK.attempts:
            code = None
        elif isinstance(e, Invalid):
            sys.stderr.write(str(e) + "\n")
            return 2
        elif isinstance(e, ProhibitedImport):
            sys.stderr.write(str(e) + "\n")
            return EXIT_PROHIBITED_IMPORT
        elif isinstance(e, SystemExit):
            raise
        else:  # no traceback, no paths
            sys.stderr.write("internal error\n")
            return 1
    if _IMPORT_BLOCK.attempts:
        sys.stderr.write("prohibited import refused: " + ", ".join(dict.fromkeys(_IMPORT_BLOCK.attempts)) + "\n")
        return EXIT_PROHIBITED_IMPORT
    return code


if __name__ == "__main__":
    sys.exit(_run())

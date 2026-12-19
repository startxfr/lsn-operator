#!/usr/bin/env python3
"""Finds the values of a Helm chart that are written into the manifests as raw text.

For every leaf of values.yaml, and for every `.Values.*` that a template reads and values.yaml does not define, it sets
one hostile value, renders the chart with `helm template`, and reads the result:

  INJECTION    the value wrote a key of its own (`lsninj`) into a manifest: a newline, or a quote that closes the quotes
               around it, is enough to add a field to a Deployment, a Job or a Service. This is the finding.
  YAMLBREAK    the value made the YAML of a manifest unreadable. The chart does not check it, and an indentation that
               fits the template would turn it into an injection.
  REFUSED      the chart stopped with a message of its own (`fail`): what a chart that types its scalars does.
  PASSTHROUGH  a map or a list that the chart copies to a manifest as it is, or into a string (envVars, annotations, extraVolumes, a JSON
               variable...): not a
               finding, but each of them is a door that the allowedValues of a suite release must keep closed (ADR-0029).
  rendered-quoted / unused / error   the value was written escaped, never written, or the render failed for another reason.

A path that is an empty map or list in values.yaml and gets a string is a type error that fails the render: it is reported
as CONTAINER-YAMLBREAK or CONTAINER-error and does not fail --check. The same holds for the paths that values.yaml does
not define ("hidden-" kinds), except for an INJECTION, which always fails.

The features that values.yaml leaves off (ingresses, monitors, jobs, proxies) are not rendered, so their values would never
be tested: --base gives a values file that turns them on, merged over values.yaml.

Usage:
  hack/chart-scalars-fuzz.py CHART_DIR [--base VALUES.yaml] [--out RESULT.json] [--passthrough-out PATHS.txt]
                                       [--only PREVIOUS.json] [--jobs N] [--keys | --keys-only] [--check]
  --keys          also set a hostile map key, and a hostile field of an item, on every map and list that a template ranges over
                  (the names of volumes and workers, the hosts and paths of an ingress...): KEYITEM-INJECTION, KEYITEM-YAMLBREAK
  --keys-only     run only that part (the rest has been run before)
  --check         exit 1 when a value is written as raw text (INJECTION, or YAMLBREAK of a scalar)
  --only          test again only the paths that a previous RESULT.json flagged (after a fix)
Needs helm 3 and python3 with PyYAML. Offline: nothing is downloaded, nothing outside CHART_DIR and the temporary files is
read or written. Run it with `python3 -I`.
"""
import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

import yaml

INJECTED_KEY = "lsninj"
PASS_KEY = "lsnpass"
PAYLOAD = 'LSNX"\n%s: true' % INJECTED_KEY
YAML_ERROR = re.compile(r"YAML parse error|error converting YAML|mapping values|could not find expected|did not find expected")


def merge(a, b):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            merge(a[k], v)
        else:
            a[k] = v
    return a


def leaves(node, path=()):
    """Yields (path, value, is_container): every leaf, an empty map or list being a leaf of its own."""
    if isinstance(node, dict) and node:
        for k, v in node.items():
            yield from leaves(v, path + (k,))
    elif isinstance(node, list) and node and all(isinstance(i, dict) for i in node):
        for i, it in enumerate(node):
            yield from leaves(it, path + (i,))
    else:
        yield path, node, isinstance(node, (dict, list))


def containers(node, path=()):
    if isinstance(node, dict):
        yield path, node
        for k, v in node.items():
            yield from containers(v, path + (k,))
    elif isinstance(node, list):
        yield path, node


def set_path(tree, path, value):
    t = tree
    for p in path[:-1]:
        if isinstance(t, dict) and p not in t:
            t[p] = {}
        t = t[p]
    t[path[-1]] = value


def get_path(tree, path):
    t = tree
    for p in path:
        t = t[p]
    return t


def find_key(node, key, at=""):
    if isinstance(node, dict):
        for k, v in node.items():
            if k == key:
                yield at + "/" + str(k)
            yield from find_key(v, key, at + "/" + str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from find_key(v, key, at + "/" + str(i))


def find_str(node, needle, at=""):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from find_str(v, needle, at + "/" + str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from find_str(v, needle, at + "/" + str(i))
    elif isinstance(node, str) and needle in node:
        yield at


def where(stdout, finder):
    hits = []
    try:
        for d in yaml.safe_load_all(stdout):
            if isinstance(d, dict):
                for p in finder(d):
                    hits.append("%s/%s%s" % (d.get("kind"), (d.get("metadata") or {}).get("name"), p))
    except yaml.YAMLError:
        return None
    return hits


class Fuzz:
    def __init__(self, chart, base, jobs, keys=False):
        self.chart = chart
        self.jobs = jobs
        self.keys = keys
        self.fields = set()
        self.vals = yaml.safe_load(open(os.path.join(chart, "values.yaml"))) or {}
        if base:
            merge(self.vals, yaml.safe_load(open(base)) or {})
        self.tmp = tempfile.mkdtemp(prefix="chart-scalars-")

    def render(self, override):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, dir=self.tmp) as f:
            yaml.safe_dump(override, f)
            name = f.name
        try:
            return subprocess.run(["helm", "template", "t", self.chart, "-f", name, "--namespace", "ns"],
                                  capture_output=True, text=True, timeout=180)
        finally:
            os.unlink(name)

    @staticmethod
    def failure(r, prefix=""):
        if YAML_ERROR.search(r.stderr):
            return prefix + "YAMLBREAK"
        if "execution error at" in r.stderr:
            return prefix + "REFUSED"
        return prefix + "error"

    def scalar(self, path, is_container):
        o = copy.deepcopy(self.vals)
        set_path(o, path, PAYLOAD)
        key = ".".join(str(p) for p in path)
        r = self.render(o)
        if r.returncode != 0:
            kind = self.failure(r)
            if is_container and kind in ("YAMLBREAK", "error"):
                kind = "CONTAINER-" + kind
            return {"path": key, "kind": kind, "detail": (r.stderr.strip().splitlines() or [""])[-1][:160]}
        hits = where(r.stdout, lambda d: find_key(d, INJECTED_KEY))
        if hits:
            return {"path": key, "kind": "INJECTION", "detail": "; ".join(hits[:3])}
        return {"path": key, "kind": "rendered-quoted" if "LSNX" in r.stdout else "unused", "detail": ""}

    def passthrough(self, path, node):
        o = copy.deepcopy(self.vals)
        key = ".".join(str(p) for p in path)
        if isinstance(node, list):
            set_path(o, path, copy.deepcopy(node) + [{"name": PASS_KEY, "value": "v", PASS_KEY: PASS_KEY}])
        elif isinstance(node, dict):
            n = copy.deepcopy(node)
            n[PASS_KEY] = PASS_KEY
            set_path(o, path, n)
        else:
            return None
        r = self.render(o)
        if r.returncode != 0:
            return {"path": key, "kind": "error", "detail": (r.stderr.strip().splitlines() or [""])[-1][:120]}
        # as a key of a manifest, or inside a string (a JSON variable that the chart builds from the map)
        hits = (where(r.stdout, lambda d: find_key(d, PASS_KEY)) or []) + (where(r.stdout, lambda d: find_str(d, PASS_KEY)) or [])
        if hits:
            return {"path": key, "kind": "PASSTHROUGH", "detail": "; ".join(sorted(set(hits))[:3])}
        return {"path": key, "kind": "unused", "detail": ""}

    def hidden(self, path, as_scalar):
        o = copy.deepcopy(self.vals)
        try:
            set_path(o, path, PAYLOAD if as_scalar else {PASS_KEY: PASS_KEY})
        except (TypeError, KeyError, IndexError):
            return None
        key = ".".join(path)
        r = self.render(o)
        if r.returncode != 0:
            return {"path": key, "kind": self.failure(r, "hidden-"), "detail": ""}
        if as_scalar:
            hits = where(r.stdout, lambda d: find_key(d, INJECTED_KEY))
            return {"path": key, "kind": "hidden-INJECTION" if hits else ("hidden-quoted" if "LSNX" in r.stdout else "hidden-unused"),
                    "detail": "; ".join((hits or [])[:3])}
        hits = (where(r.stdout, lambda d: find_key(d, PASS_KEY)) or []) + (where(r.stdout, lambda d: find_str(d, PASS_KEY)) or [])
        return {"path": key, "kind": "hidden-PASSTHROUGH" if hits else "hidden-unused", "detail": "; ".join(sorted(set(hits))[:3])}

    def hidden_paths(self):
        refs = set()
        for root, _, files in os.walk(os.path.join(self.chart, "templates")):
            for fn in files:
                for m in re.finditer(r"\.Values\.([A-Za-z0-9_.]+)", open(os.path.join(root, fn)).read()):
                    refs.add(m.group(1))
        out = []
        for ref in sorted(refs):
            p = tuple(ref.split("."))
            try:
                get_path(self.vals, p)
            except (KeyError, TypeError, IndexError):
                out.append(p)
        return out

    # what a field of an item holds when it is not the one under test; a field that holds a list gets a list of the hostile value
    BENIGN = {"readOnly": False, "type": "emptyDir", "code": 302, "port": 80, "replicas": 1, "enabled": True, "tls": False,
              "hosts": ["a.example.com"], "paths": [{"path": "/a", "pathType": "Prefix"}], "path": "/a"}

    def range_sites(self):
        """The maps and lists that a template ranges over, with the fields it reads from each item: {dotted path: {fields}}."""
        sites = {}
        for root, _, files in os.walk(os.path.join(self.chart, "templates")):
            for fn in sorted(files):
                lines = open(os.path.join(root, fn)).read().splitlines()
                for i, line in enumerate(lines):
                    m = re.search(r"range[^}]*?\$?\.Values\.([A-Za-z0-9_.]+)", line)
                    if not m:
                        continue
                    block = re.sub(r"\$?\.Values\.[A-Za-z0-9_.]+|\$\.(Chart|Release|Capabilities|Template)\.[A-Za-z0-9_.]+", " ", "\n".join(lines[i + 1:i + 16]))
                    fields = {f for f in re.findall(r"(?<![\w}\"])(?:\$\w+)?\.([A-Za-z]\w*)", block)}
                    sites.setdefault(m.group(1), set()).update(fields - {"Values", "Chart", "Release"})
        return sites

    def keyitem(self, path, field, kind):
        """One hostile map key (field is None), or one hostile field of an item of a map or a list, the other fields being harmless."""
        fields = sorted(self.fields)
        item = {f: self.BENIGN.get(f, "a") for f in fields}
        o = copy.deepcopy(self.vals)
        try:
            node = get_path(o, path)
        except (KeyError, TypeError, IndexError):
            node = None
        name = ".".join(path)
        if field is None:
            val = {PAYLOAD: item} if kind == "dict" else [PAYLOAD]
            what = "key"
        else:
            if isinstance(item.get(field), list):
                item[field] = [{k: PAYLOAD for k in item[field][0]}] if isinstance(item[field][0], dict) else [PAYLOAD]
            else:
                item[field] = PAYLOAD
            val = {"a": item} if kind == "dict" else [item]
            what = "item.%s" % field
        if kind == "dict":
            new = dict(node) if isinstance(node, dict) else {}
            new.update(val)
        else:
            new = (list(node) if isinstance(node, list) else []) + val
        try:
            set_path(o, path, new)
        except (KeyError, TypeError, IndexError):
            return None
        r = self.render(o)
        label = "%s[%s]" % (name, what)
        if r.returncode != 0:
            kind_ = self.failure(r)
            return {"path": label, "kind": "KEYITEM-" + kind_ if kind_ == "YAMLBREAK" else "keyitem-" + kind_, "detail": (r.stderr.strip().splitlines() or [""])[-1][:160]}
        hits = where(r.stdout, lambda d: find_key(d, INJECTED_KEY))
        if hits:
            return {"path": label, "kind": "KEYITEM-INJECTION", "detail": "; ".join(hits[:3])}
        return {"path": label, "kind": "keyitem-quoted" if "LSNX" in r.stdout else "keyitem-unused", "detail": ""}

    def keyitem_jobs(self):
        sites = self.range_sites()
        self.fields = set().union(*sites.values()) if sites else set()
        jobs = []
        for dotted, fields in sorted(sites.items()):
            path = tuple(dotted.split("."))
            try:
                node = get_path(self.vals, path)
            except (KeyError, TypeError, IndexError):
                node = None
            if node is not None and not isinstance(node, (dict, list)):
                continue
            # a path that values.yaml does not define may be a map or a list: both are tried
            for kind in (("dict", "list") if node is None else ("dict" if isinstance(node, dict) else "list",)):
                jobs.append(("keyitem", path, (None, kind)))
                for f in sorted(fields):
                    jobs.append(("keyitem", path, (f, kind)))
        return jobs

    def run(self, only):
        jobs = []
        if self.keys != "only":
            jobs = [("scalar", p, c) for p, v, c in leaves(self.vals)]
            jobs += [("pass", p, n) for p, n in containers(self.vals) if p]
            for p in self.hidden_paths():
                jobs += [("hidden-scalar", p, True), ("hidden-pass", p, False)]
        if self.keys:
            jobs += self.keyitem_jobs()
        if only:
            keep = {r["path"] for r in json.load(open(only)) if r["kind"] not in ("unused", "rendered-quoted", "hidden-unused", "hidden-quoted")}
            jobs = [j for j in jobs if ".".join(str(x) for x in j[1]) in keep]

        def work(job):
            kind, path, arg = job
            try:
                if kind == "scalar":
                    return self.scalar(path, arg)
                if kind == "pass":
                    return self.passthrough(path, arg)
                if kind == "keyitem":
                    return self.keyitem(path, arg[0], arg[1])
                return self.hidden(path, arg)
            except subprocess.TimeoutExpired:
                return {"path": ".".join(str(x) for x in path), "kind": "error", "detail": "helm template timed out"}

        with ThreadPoolExecutor(max_workers=self.jobs) as ex:
            return [r for r in ex.map(work, jobs) if r]


FAILS = ("INJECTION", "YAMLBREAK", "hidden-INJECTION", "KEYITEM-INJECTION", "KEYITEM-YAMLBREAK")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("chart")
    ap.add_argument("--base")
    ap.add_argument("--out")
    ap.add_argument("--passthrough-out")
    ap.add_argument("--only")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--keys", action="store_true")
    ap.add_argument("--keys-only", action="store_true")
    a = ap.parse_args()
    if not os.path.isfile(os.path.join(a.chart, "values.yaml")):
        sys.exit("%s has no values.yaml" % a.chart)
    results = Fuzz(a.chart, a.base, a.jobs, "only" if a.keys_only else a.keys).run(a.only)
    if a.out:
        json.dump(results, open(a.out, "w"), indent=1)
    if a.passthrough_out:
        open(a.passthrough_out, "w").write("".join(p + "\n" for p in sorted({r["path"] for r in results if r["kind"] in ("PASSTHROUGH", "hidden-PASSTHROUGH")})))
    print(a.chart, dict(sorted(Counter(r["kind"] for r in results).items())))
    bad = [r for r in results if r["kind"] in FAILS]
    for r in bad:
        print("  %-18s %s  %s" % (r["kind"], r["path"], r["detail"]))
    if a.check and bad:
        sys.exit(1)


if __name__ == "__main__":
    main()

"""Private pinned-source case selection; native nextest exact-name execution only."""
import json
from collections import Counter

FILE = ".ci-app-cases.json"
REASONS = {"new", "changed", "earlier-failed"}
KEY = ("folder", "package", "kind", "target")

def parse(text):
    def unique(pairs):
        value={}
        for key,item in pairs:
            if key in value:raise ValueError("duplicate selection field")
            value[key]=item
        return value
    if len(text.encode())>1024*1024:raise ValueError("case list too large")
    value=json.loads(text,object_pairs_hook=unique)
    if set(value)!={"schema","systems"} or type(value["schema"]) is not int or value["schema"]!=1 or set(value["systems"])!={"linux","windows"}:raise ValueError("case list schema")
    for rows in value["systems"].values():
        if not isinstance(rows,list):raise ValueError("case rows")
        seen=set()
        for row in rows:
            if set(row)!=set(KEY)|{"cases"} or any(not isinstance(row[k],str) or not row[k] for k in KEY):raise ValueError("case program identity")
            key=tuple(row[k] for k in KEY)
            if key in seen:raise ValueError("duplicate case program")
            seen.add(key)
            if not isinstance(row["cases"],list) or not row["cases"]:raise ValueError("empty program case list")
            names=set()
            for case in row["cases"]:
                if set(case)!={"name","reason"} or not isinstance(case["reason"],str) or case["reason"] not in REASONS or not isinstance(case["name"],str) or not case["name"] or len(case["name"].encode("utf-8"))>1024 or any(ord(c)<32 for c in case["name"]) or case["name"].startswith("-"):raise ValueError("invalid exact case")
                if case["name"] in names:raise ValueError("duplicate exact case")
                names.add(case["name"])
    return value

def apply(programs,specs,system):
    selected={}
    for alias,spec in specs.items():
        for row in spec["systems"][system]:
            matches=[p for p in programs if p["alias"]==alias and all(p[k]==row[k] for k in KEY)]
            if len(matches)!=1 or matches[0]["excluded"] or matches[0]["runner"]!="nextest":raise ValueError("listed program missing, excluded or lacks verified nextest case semantics")
            selected[matches[0]["id"]]=[c["name"] for c in row["cases"]]
    if not selected:raise ValueError("empty combined case selection")
    for p in programs:
        if p["id"] in selected:p["cases"]=selected[p["id"]]
        else:p["excluded"]=p["excluded"] or "not selected by pinned case list"

def native_args(names):
    return ["--ignore-default-filter","--run-ignored","all","--","--exact"]+list(names)

def verify(names,suites):
    cases=[case for suite in (suites or {}).values() for case in suite.iter("testcase")]
    actual=[c.get("name") for c in cases]
    if Counter(actual)!=Counter(names) or any(c.find("skipped") is not None for c in cases):
        raise ValueError("selected case census differs: expected %r; observed %r" % (names,actual))
    return cases


def complete_parts(text, total):
    parts=json.loads(text)
    if not isinstance(parts,list) or any(type(p) is not int for p in parts) or sorted(parts)!=list(range(1,total+1)):
        raise ValueError("case execution requires every partition exactly once")


def enabled(source, system, faults):
    return system in ("linux", "windows") and (source == "private" or any(f.startswith("case-") for f in faults))

def chunks(names, limit=4096):
    group=[];size=0
    for name in names:
        cost=len(name.encode("utf-8"))+4
        if group and size+cost>limit:
            yield group
            group=[];size=0
        group.append(name);size+=cost
    if group:yield group

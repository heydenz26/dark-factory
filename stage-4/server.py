#!/usr/bin/env python3
"""Exposure Stage 4 HTTP API. Standard-library only."""
import copy
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
from collections import deque
from functools import cmp_to_key
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = int(os.environ.get("PORT", "8080"))
DATA_FILE = os.environ.get("DATA_FILE", "/data/exposure.json")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
IDENT = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VERSION = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUM = r"(?:0|[1-9][0-9]{0,8})"
LOCK = threading.RLock()


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


def fail(status, code, message):
    raise ApiError(status, code, message)


def error(status, code, message):
    return status, {"error": {"code": code, "message": message}}


def empty_state():
    return {"teams": {}, "deployments": {}, "tokens": {}, "used_tokens": [],
            "feed_token": None, "scanner_token": None, "ops_token": None,
            "releases": [], "advisories": {}, "scans": [], "changes": [],
            "exposures": {}, "closed_exposures": [], "plans": {},
            "yanks": [], "freezes": [], "highest_day": 0, "idempotency": {},
            "initial_deployments": {}, "timeline": [], "history_floor": 0,
            "journal": [], "sequence": 0, "acceptances": []}


def load_state():
    try:
        with open(DATA_FILE, "r", encoding="utf8") as f:
            obj = json.load(f)
        if not isinstance(obj, dict) or obj.get("format") != 1 or not isinstance(obj.get("state"), dict):
            return empty_state()
        s = obj["state"]
        required = set(empty_state())
        if set(s) != required:
            return empty_state()
        return s
    except FileNotFoundError:
        return empty_state()
    except (OSError, ValueError, TypeError):
        return empty_state()


STATE = load_state()


def persist(state):
    directory = os.path.dirname(DATA_FILE) or "."
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".exposure-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf8") as f:
            json.dump({"format": 1, "state": state}, f, separators=(",", ":"), sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, DATA_FILE)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def state_digest(state):
    encoded=json.dumps(state,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")
    return hashlib.sha256(b"exposure-stage-4\0"+encoded).hexdigest()


def stage3_state_digest(state):
    encoded=json.dumps(state,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")
    return hashlib.sha256(b"exposure-stage-3\0"+encoded).hexdigest()


def stage2_state_digest(state):
    encoded=json.dumps(state,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")
    return hashlib.sha256(b"exposure-stage-2\0"+encoded).hexdigest()


def stage1_state_digest(state):
    encoded=json.dumps(state,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf8")
    return hashlib.sha256(b"exposure-stage-1\0"+encoded).hexdigest()


def is_int(x, lo, hi):
    return type(x) is int and lo <= x <= hi


def obj(x, fields):
    if not isinstance(x, dict) or set(x) != set(fields):
        fail(422, "validation_failed", "Expected an object with exactly the required fields")


def int_field(x, name, lo, hi):
    if name not in x or not is_int(x[name], lo, hi):
        fail(422, "validation_failed", f"Invalid {name}")
    return x[name]


def string_field(x, name, pattern=None, nonempty=False):
    v = x.get(name)
    if not isinstance(v, str) or (nonempty and not v) or (pattern and not pattern.fullmatch(v)):
        fail(422, "validation_failed", f"Invalid {name}")
    return v


def ecosystem_value(value=None):
    if value is None: return "plain"
    if not isinstance(value,str) or value not in ECOSYSTEMS: fail(422,"validation_failed","Invalid ecosystem")
    return value


def request_ecosystem(record):
    if "ecosystem" not in record: return "plain"
    value=record["ecosystem"]
    if not isinstance(value,str) or value not in ECOSYSTEMS: fail(422,"validation_failed","Invalid ecosystem")
    return value


def package_key(ecosystem,package):
    return ecosystem+"\0"+package


def parse_version(v,ecosystem="plain"):
    ecosystem=ecosystem_value(ecosystem)
    if not isinstance(v,str) or len(v)>64: fail(422,"validation_failed","Invalid version")
    if ecosystem=="plain":
        if not VERSION.fullmatch(v): fail(422,"validation_failed","Invalid version")
        return tuple(int(p) for p in v.split("."))
    if ecosystem=="wren":
        core="("+NUM+r")\.("+NUM+r")\.("+NUM+r")"
        m=re.fullmatch(core+r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?",v)
        if not m: fail(422,"validation_failed","Invalid version")
        prerelease=[]
        if m.group(4):
            for ident in m.group(4).split("."):
                if ident.isdigit():
                    if len(ident)>9 or len(ident)>1 and ident[0]=="0": fail(422,"validation_failed","Invalid version")
                    prerelease.append((1,int(ident)))
                else: prerelease.append((0,ident))
        return (int(m.group(1)),int(m.group(2)),int(m.group(3)),(0,tuple(prerelease)) if m.group(4) else (1,()))
    if ecosystem=="heron":
        m=re.fullmatch(r"(?:("+NUM+r")!)?((?:"+NUM+r")(?:\."+NUM+r"){0,4})(?:(a|b|rc)("+NUM+r")|\.(post|dev)("+NUM+r"))?",v)
        if not m: fail(422,"validation_failed","Invalid version")
        release=tuple(int(x) for x in m.group(2).split(".")); release+=(0,)*(5-len(release))
        suffix=m.group(3) or m.group(5); rank={"dev":0,"a":1,"b":2,"rc":3,None:4,"post":5}[suffix]
        suffix_number=m.group(4) or m.group(6)
        return (int(m.group(1) or 0),release,rank,int(suffix_number or 0))
    if ecosystem=="crane":
        m=re.fullmatch(r"(?:("+NUM+r")\:)?(?P<up>[0-9A-Za-z.+~]+)(?:-(?P<rev>[0-9A-Za-z.+~]+))?",v)
        if not m or not m.group("up")[0].isdigit(): fail(422,"validation_failed","Invalid version")
        for part in (m.group("up"),m.group("rev") or "0"):
            if any(len(run)>9 for run in re.findall(r"[0-9]+",part)): fail(422,"validation_failed","Invalid version")
        return (int(m.group(1) or 0),m.group("up"),m.group("rev") or "0")
    fail(422,"validation_failed","Invalid ecosystem")


def _crane_part_cmp(a,b):
    i=j=0
    while i<len(a) or j<len(b):
        while (i<len(a) and not a[i].isdigit()) or (j<len(b) and not b[j].isdigit()):
            ac=a[i] if i<len(a) and not a[i].isdigit() else ""
            bc=b[j] if j<len(b) and not b[j].isdigit() else ""
            def order(c):
                if c=="~": return -1
                if c=="": return 0
                if "A"<=c<="Z": return 1+ord(c)-ord("A")
                if "a"<=c<="z": return 27+ord(c)-ord("a")
                return 100 if c=="." else 101
            if order(ac)!=order(bc): return -1 if order(ac)<order(bc) else 1
            if ac: i+=1
            if bc: j+=1
        ai=i
        while i<len(a) and a[i].isdigit(): i+=1
        bj=j
        while j<len(b) and b[j].isdigit(): j+=1
        av=a[ai:i].lstrip("0") or "0"; bv=b[bj:j].lstrip("0") or "0"
        if len(av)!=len(bv): return -1 if len(av)<len(bv) else 1
        if av!=bv: return -1 if av<bv else 1
    return 0


def version_compare(a,b,ecosystem="plain"):
    ecosystem=ecosystem_value(ecosystem); x=parse_version(a,ecosystem); y=parse_version(b,ecosystem)
    if ecosystem=="crane":
        if x[0]!=y[0]: return -1 if x[0]<y[0] else 1
        c=_crane_part_cmp(x[1],y[1]); return c if c else _crane_part_cmp(x[2],y[2])
    return (x>y)-(x<y)


def validate_range(r,ecosystem="plain"):
    obj(r, ("introduced", "fixed"))
    intro, fixed = r["introduced"], r["fixed"]
    if intro is not None: parse_version(intro,ecosystem)
    if fixed is not None: parse_version(fixed,ecosystem)
    if intro is not None and fixed is not None and version_compare(intro,fixed,ecosystem)>=0:
        fail(422, "validation_failed", "Range introduced must be older than fixed")
    return {"introduced": intro, "fixed": fixed}


def in_range(version,r,ecosystem="plain"):
    return (r["introduced"] is None or version_compare(version,r["introduced"],ecosystem)>=0) and \
           (r["fixed"] is None or version_compare(version,r["fixed"],ecosystem)<0)


def released(state, ecosystem, package, version):
    return any(r["ecosystem"]==ecosystem and r["package"]==package and version_compare(r["version"],version,ecosystem)==0 for r in state["releases"])


def release_for(state,ecosystem,package,version):
    return next((r for r in state["releases"] if r["ecosystem"]==ecosystem and r["package"]==package and version_compare(r["version"],version,ecosystem)==0),None)


def caller_for_token(state, token):
    if not token:
        return None
    if token in (state["feed_token"], state["scanner_token"], state["ops_token"]):
        return "feed" if token == state["feed_token"] else "scanner" if token == state["scanner_token"] else "ops"
    return state["tokens"].get(token)


def authorize(state, headers, allowed):
    h = headers.get("Authorization", "")
    token = h[7:] if h.startswith("Bearer ") else ""
    caller = caller_for_token(state, token)
    if caller is None:
        fail(401, "unauthenticated", "A valid bearer token is required")
    role = caller if isinstance(caller, str) else "team"
    if role not in allowed:
        fail(403, "forbidden", "This caller cannot perform that operation")
    return caller, token


def windows_valid(w):
    return isinstance(w, list) and len(w) > 0 and all(is_int(d, 0, 6) for d in w) and len(set(w)) == len(w)


def deployment_view(state, did):
    d = state["deployments"][did]
    runs = d["packages"]
    package_rows=[]
    for key,version in runs.items():
        ecosystem,package=key.split("\0",1)
        package_rows.append({"ecosystem":ecosystem,"package":package,"version":version})
    package_rows.sort(key=lambda p:(p["ecosystem"],p["package"]))
    return {"deployment_id": did, "team_id": d["team_id"], "criticality": d["criticality"],
            "windows": d["windows"],
            "packages": package_rows,
            "last_scan_day": d["last_scan_day"]}


def exposure_delay(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def refresh_exposures(state, day):
    should = {}
    for did, d in state["deployments"].items():
        for aid, a in state["advisories"].items():
            eco=a.get("ecosystem","plain")
            v = d["packages"].get(package_key(eco,a["package"]))
            if v is not None and (a.get("withdrawn_day") is None or day<a["withdrawn_day"]) and any(in_range(v, r,eco) for r in a["ranges"]):
                key = did + "\0" + aid
                should[key] = (did, aid, eco, a["package"], v, a)
    for key in list(state["exposures"]):
        if key not in should:
            old = state["exposures"].pop(key)
            old["closed_day"] = day
            state["closed_exposures"].append(old)
    for key, (did, aid, ecosystem, package, version, adv) in should.items():
        if key in state["exposures"]:
            state["exposures"][key]["version"] = version
        else:
            opened = max(day, adv["published_day"])
            state["exposures"][key] = {"deployment_id": did, "advisory_id": aid,
                "ecosystem":ecosystem,"package": package, "version": version, "opened_day": opened,
                "fix_by": opened + exposure_delay(adv["severity"])}


def exposure_rows(state, at_day=None):
    rows = []
    day = state["highest_day"] if at_day is None else at_day
    for e in state["exposures"].values():
        a = state["advisories"][e["advisory_id"]]
        fix_by=e["opened_day"]+exposure_delay(a["severity"])
        accepted=[x["until"] for x in state.get("acceptances",[]) if x["deployment_id"]==e["deployment_id"] and x["advisory_id"]==e["advisory_id"] and x["from"]<=day<=x["until"]]
        accepted_until=max(accepted) if accepted else None
        via = dependency_via(state, e["deployment_id"], package_key(e.get("ecosystem", "plain"), e["package"]))
        rows.append({**e, "fix_by":fix_by,"accepted_until":accepted_until,"via": via, "exploited": a["exploited_day"] is not None and a["exploited_day"] <= day,
                     "overdue": accepted_until is None and day > fix_by})
    return sorted(rows, key=lambda e: (e["deployment_id"], e["advisory_id"]))


def dependency_via(state, did, target_key):
    """Top-level installed packages that can reach target through declared dependencies."""
    runs = state["deployments"][did]["packages"]
    graph = {key: [] for key in runs}
    indegree = {key: 0 for key in runs}
    for source_key, version in runs.items():
        eco, package = source_key.split("\0", 1)
        release = release_for(state, eco, package, version)
        if not release:
            continue
        for req in release.get("requires", []):
            key = package_key(eco, req["package"])
            if key in runs:
                graph[source_key].append(key)
                indegree[key] += 1
    via = []
    for root in graph:
        if indegree[root] != 0:
            continue
        seen = set()
        stack = [root]
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            stack.extend(graph[node])
        if target_key in seen:
            via.append(root.split("\0", 1)[1])
    return sorted(set(via))


def migrate_stage1_state(source):
    s=copy.deepcopy(source)
    s["yanks"]=[]; s["freezes"]=[]
    for r in s["releases"]: r["ecosystem"]="plain"
    for a in s["advisories"].values():
        a["ecosystem"]="plain"; a["amended_day"]=None; a["withdrawn_day"]=None
    for d in s["deployments"].values():
        d["packages"]={package_key("plain",p):v for p,v in d["packages"].items()}
    for scan in s["scans"]:
        scan["packages"]={package_key("plain",p):v for p,v in scan["packages"].items()}
    for e in list(s["exposures"].values())+s["closed_exposures"]: e["ecosystem"]="plain"
    for plan in s["plans"].values():
        for upgrade in plan["upgrades"]: upgrade["ecosystem"]="plain"
    for release in s["releases"]: release["requires"] = []
    s["initial_deployments"] = {did: {"team_id": d["team_id"], "criticality": d["criticality"],
        "windows": list(d["windows"])} for did,d in s["deployments"].items()}
    s["history_floor"] = s["highest_day"]
    s["changes"] = []
    s["timeline"] = legacy_timeline(s)
    s["journal"] = []; s["sequence"] = 0; s["acceptances"] = []
    return s


def migrate_stage2_state(source):
    s = copy.deepcopy(source)
    for a in s["advisories"].values():
        a.setdefault("amended_day",None); a.setdefault("withdrawn_day",None)
    for release in s["releases"]:
        release["requires"] = []
    s["initial_deployments"] = {did: {"team_id": d["team_id"], "criticality": d["criticality"],
        "windows": list(d["windows"])} for did,d in s["deployments"].items()}
    s["history_floor"] = s["highest_day"]
    s["changes"] = []
    s["timeline"] = legacy_timeline(s)
    s["journal"] = []; s["sequence"] = 0; s["acceptances"] = []
    return s


def migrate_stage3_state(source):
    s=copy.deepcopy(source)
    for a in s["advisories"].values():
        a.setdefault("amended_day",None); a.setdefault("withdrawn_day",None)
    s["journal"]=[]; s["sequence"]=0; s["acceptances"]=[]
    s["history_floor"]=s["highest_day"]
    s["initial_deployments"]={did:{"team_id":d["team_id"],"criticality":d["criticality"],"windows":list(d["windows"])} for did,d in s["deployments"].items()}
    s["changes"]=[]
    return s


def legacy_timeline(state):
    events=[]
    for aid,a in state["advisories"].items():
        events.append((a["published_day"], 0, {"type":"advisory","day":a["published_day"],"advisory_id":aid}))
    for scan in state["scans"]:
        events.append((scan["day"], 1, {"type":"scan","day":scan["day"],"deployment_id":scan["deployment_id"],"packages":copy.deepcopy(scan["packages"])}))
    return [x[2] for x in sorted(events,key=lambda x:(x[0],x[1]))]


def historical_state(state, day, known=None):
    snap=copy.deepcopy(state)
    snap["highest_day"]=day
    snap["releases"]=[r for r in state["releases"] if r["day"]<=day]
    snap["yanks"]=[y for y in state["yanks"] if y["day"]<=day]
    snap["freezes"]=[f for f in state["freezes"] if f["day"]<=day]
    snap["advisories"]={}
    for did,d in snap["deployments"].items():
        initial=state.get("initial_deployments",{}).get(did, {"team_id":d["team_id"],"criticality":d["criticality"],"windows":d["windows"]})
        d.update(copy.deepcopy(initial)); d["packages"]={}; d["last_scan_day"]=None
    snap["exposures"]={}; snap["closed_exposures"]=[]
    snap["acceptances"]=[]
    events=state.get("timeline",legacy_timeline(state))
    cutoff=None
    if known is not None:
        for entry in state.get("journal",[]):
            if entry["day"]>known:
                cutoff=entry["seq"]
                break
    for event in sorted(events,key=lambda e:(e["day"],e.get("seq",0))):
        if cutoff is not None and event.get("seq",0)>=cutoff: continue
        if event["day"]>day:
            continue
        if event["type"]=="advisory":
            aid=event["advisory_id"]
            a=copy.deepcopy(event.get("record",state["advisories"].get(aid)))
            if a is not None:
                a["exploited_day"]=None; a["amended_day"]=None; a["withdrawn_day"]=None
                snap["advisories"][aid]=a; refresh_exposures(snap,event["day"])
        elif event["type"] in ("amendment","withdrawal","exploit"):
            aid=event["advisory_id"]
            if aid not in snap["advisories"]: continue
            a=snap["advisories"][aid]
            if event["type"]=="amendment":
                a["ranges"]=copy.deepcopy(event["ranges"]); a["severity"]=event["severity"]; a["amended_day"]=event["day"]
            elif event["type"]=="withdrawal": a["withdrawn_day"]=event["day"]
            else: a["exploited_day"]=event["exploited_day"]
            refresh_exposures(snap,event["day"])
        elif event["type"]=="scan":
            did=event["deployment_id"]
            if did not in snap["deployments"]:
                continue
            d=snap["deployments"][did]
            if d["last_scan_day"] is None or event["day"]>=d["last_scan_day"]:
                d["packages"]=copy.deepcopy(event["packages"]); d["last_scan_day"]=event["day"]
            refresh_exposures(snap,event["day"])
        elif event["type"]=="change":
            d=snap["deployments"][event["deployment_id"]]
            d["criticality"]=event["criticality"]; d["windows"]=copy.deepcopy(event["windows"])
        elif event["type"]=="acceptance":
            snap["acceptances"].append(copy.deepcopy(event["acceptance"]))
    return snap


def query_day(query, state):
    raw=query.get("as_of",[None])[0]
    if raw is None:
        return None
    if not re.fullmatch(r"[0-9]+",raw):
        fail(422,"validation_failed","Invalid as_of")
    day=int(raw)
    if day<state.get("history_floor",0) or day>state["highest_day"]:
        fail(422,"validation_failed","Invalid as_of")
    return day


def query_known(query,state,as_of):
    raw=query.get("known",[None])[0]
    if raw is None: return None
    if as_of is None or not re.fullmatch(r"[0-9]+",raw): fail(422,"validation_failed","Invalid known")
    day=int(raw)
    if day<as_of or day>state["highest_day"] or day<state.get("history_floor",0): fail(422,"validation_failed","Invalid known")
    return day


def yanked(state, ecosystem, package, version):
    return any(y["ecosystem"]==ecosystem and y["package"]==package and
        version_compare(y["version"],version,ecosystem)==0 for y in state["yanks"])


def newer_releases(state, ecosystem, package, current):
    rows=[r for r in state["releases"] if r["ecosystem"]==ecosystem and r["package"]==package and
        version_compare(r["version"],current,ecosystem)>0 and not yanked(state,ecosystem,package,r["version"])]
    rows.sort(key=cmp_to_key(lambda a,b:version_compare(a["version"],b["version"],ecosystem)))
    return rows


def requirements_violations(state, did, upgrades):
    runs=state["deployments"][did]["packages"]
    final=dict(runs)
    final.update(upgrades)
    changed=set(upgrades)
    violations=[]
    for source_key in changed:
        eco,package=source_key.split("\0",1)
        release=release_for(state,eco,package,final[source_key])
        if release is None:
            return [(source_key,None,None)]
        for req in release.get("requires",[]):
            target=package_key(eco,req["package"])
            if target not in final or not in_range(final[target],req["range"],eco):
                violations.append((source_key,target,req["range"]))
    for source_key,version in final.items():
        eco,package=source_key.split("\0",1)
        release=release_for(state,eco,package,version)
        if not release:
            continue
        for req in release.get("requires",[]):
            target=package_key(eco,req["package"])
            if target in changed and (target not in final or not in_range(final[target],req["range"],eco)):
                violations.append((source_key,target,req["range"]))
    unique=[]; seen=set()
    for issue in violations:
        key=(issue[0],issue[1],json.dumps(issue[2],sort_keys=True))
        if key not in seen:
            seen.add(key); unique.append(issue)
    return unique


def valid_upgrade_set(state, did, upgrades):
    return not requirements_violations(state,did,upgrades)


def slot_id(upgrade):
    if upgrade["ecosystem"]=="plain":
        return ("plain",upgrade["deployment_id"],upgrade["package"])
    return (upgrade["ecosystem"],upgrade["package"],upgrade["version"])


def plan_slots(chosen):
    return {slot_id(u) for u in chosen}


def exposure_weight(state, exposure, day):
    if any(x["deployment_id"]==exposure["deployment_id"] and x["advisory_id"]==exposure["advisory_id"] and x["from"]<=day<=x["until"] for x in state.get("acceptances",[])):
        return 0
    advisory=state["advisories"][exposure["advisory_id"]]
    deployment=state["deployments"][exposure["deployment_id"]]
    return deployment["criticality"]*advisory["severity"]*(10 if advisory["exploited_day"] is not None and advisory["exploited_day"]<=day else 1)*(5 if day>exposure["fix_by"] else 1)


def closes_exposure(state, exposure, version):
    advisory=state["advisories"][exposure["advisory_id"]]
    eco=exposure.get("ecosystem","plain")
    return not any(in_range(version,r,eco) for r in advisory["ranges"])


def _can_add_slots(chosen, additions, limit):
    return len(plan_slots(chosen+additions))<=limit


def find_closing_bundle(state, exposure, chosen, limit, max_states=12000):
    did=exposure["deployment_id"]
    eco=exposure.get("ecosystem","plain"); package=exposure["package"]
    target=package_key(eco,package)
    runs=state["deployments"][did]["packages"]
    if target not in runs or any(u["deployment_id"]==did and package_key(u["ecosystem"],u["package"])==target for u in chosen):
        return None
    blocked={package_key(u["ecosystem"],u["package"]) for u in chosen if u["deployment_id"]==did}
    candidates=newer_releases(state,eco,package,runs[target])
    candidates=[r for r in candidates if closes_exposure(state,exposure,r["version"])]
    queue=deque()
    for release in candidates:
        first={target:release["version"]}
        addition=[{"deployment_id":did,"ecosystem":eco,"package":package,"version":release["version"]}]
        if _can_add_slots(chosen,addition,limit):
            queue.append(first)
    visited=set(); examined=0
    while queue and examined<max_states:
        upgrades=queue.popleft(); examined+=1
        signature=tuple(sorted(upgrades.items()))
        if signature in visited:
            continue
        visited.add(signature)
        additions=[{"deployment_id":did,"ecosystem":k.split("\0",1)[0],"package":k.split("\0",1)[1],"version":v} for k,v in upgrades.items()]
        if not _can_add_slots(chosen,additions,limit):
            continue
        violations=requirements_violations(state,did,upgrades)
        if not violations:
            return additions
        source_key,target_key,range_value=violations[0]
        options=[]
        if target_key is not None and target_key not in upgrades and target_key not in blocked and target_key in runs:
            teco,tpkg=target_key.split("\0",1)
            for rel in newer_releases(state,teco,tpkg,runs[target_key]):
                if range_value is None or in_range(rel["version"],range_value,teco):
                    options.append((target_key,rel["version"]))
        if source_key not in upgrades and source_key not in blocked and source_key in runs:
            seco,spkg=source_key.split("\0",1)
            for rel in newer_releases(state,seco,spkg,runs[source_key]):
                options.append((source_key,rel["version"]))
        for key,version in options:
            changed=dict(upgrades); changed[key]=version
            extra=[{"deployment_id":did,"ecosystem":k.split("\0",1)[0],"package":k.split("\0",1)[1],"version":v} for k,v in changed.items()]
            if _can_add_slots(chosen,extra,limit):
                queue.append(changed)
    return None


def validate_reset(body):
    obj(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        fail(422, "validation_failed", "teams and deployments must be arrays")
    s = empty_state()
    tokens = set()
    def token(t):
        if not isinstance(t, str) or not t or t in tokens:
            fail(422, "validation_failed", "Tokens must be unique non-empty strings")
        tokens.add(t)
    for x in body["teams"]:
        obj(x, ("team_id", "token"))
        tid = string_field(x, "team_id", IDENT)
        token(string_field(x, "token", nonempty=True))
        if tid in s["teams"]:
            fail(422, "validation_failed", "Duplicate team id")
        s["teams"][tid] = {"token": x["token"]}
        s["tokens"][x["token"]] = {"team_id": tid}
    for x in body["deployments"]:
        obj(x, ("deployment_id", "team_id", "criticality", "windows"))
        did = string_field(x, "deployment_id", IDENT)
        tid = string_field(x, "team_id", IDENT)
        if did in s["deployments"] or tid not in s["teams"]:
            fail(422, "validation_failed", "Duplicate deployment or unknown team")
        if not is_int(x["criticality"], 1, 5) or not windows_valid(x["windows"]):
            fail(422, "validation_failed", "Invalid deployment settings")
        s["deployments"][did] = {"team_id": tid, "criticality": x["criticality"],
            "windows": sorted(x["windows"]), "packages": {}, "last_scan_day": None}
    for key in ("feed_token", "scanner_token", "ops_token"):
        token(string_field(body, key, nonempty=True))
        s[key] = body[key]
    s["used_tokens"] = sorted(tokens)
    s["initial_deployments"] = {did: {"team_id": d["team_id"], "criticality": d["criticality"],
        "windows": list(d["windows"])} for did,d in s["deployments"].items()}
    return s


def check_body_endpoint(method, path, body):
    if method != "POST" or path.startswith("/_test/"):
        return
    if path not in ("/releases", "/advisories", "/tokens", "/plans") and not re.fullmatch(r"/advisories/[^/]+/exploited|/deployments/[^/]+/(scans|changes)", path):
        return
    # Format and length are checked after authorization and path-id validation by dispatch.


class MalformedBody:
    pass


def validate_request_shape(method, path, body, state=None):
    """Validate body syntax before idempotency and stale-time processing."""
    if method != "POST" or path.startswith("/_test/"):
        return
    if isinstance(body, MalformedBody) or not isinstance(body, dict):
        fail(422, "validation_failed", "Malformed JSON body")
    if path == "/releases":
        allowed={"package","version","day"}
        if set(body) not in (allowed,allowed|{"ecosystem"},allowed|{"requires"},allowed|{"ecosystem","requires"}): fail(422,"validation_failed","Invalid release fields")
        eco=request_ecosystem(body); string_field(body,"package",NAME); parse_version(string_field(body,"version"),eco); int_field(body,"day",0,2**63-1)
        requires=body.get("requires",[])
        if not isinstance(requires,list) or len(requires)>10: fail(422,"validation_failed","Invalid requirements")
        seen=set()
        for req in requires:
            if not isinstance(req,dict) or set(req)!={"package","range"}: fail(422,"validation_failed","Invalid requirement")
            dep=string_field(req,"package",NAME)
            if dep==body["package"] or dep in seen: fail(422,"validation_failed","Duplicate or self requirement")
            seen.add(dep); validate_range(req["range"],eco)
    elif path == "/advisories":
        required={"advisory_id","package","ranges","severity","likelihood","day"}
        if set(body) not in (required,required|{"ecosystem"}): fail(422,"validation_failed","Invalid advisory fields")
        eco=request_ecosystem(body); string_field(body,"advisory_id",IDENT); string_field(body,"package",NAME); int_field(body,"day",0,2**63-1)
        if not isinstance(body["ranges"],list) or not 1<=len(body["ranges"])<=10: fail(422,"validation_failed","Invalid ranges")
        for r in body["ranges"]: validate_range(r,eco)
        int_field(body,"severity",0,100); int_field(body,"likelihood",0,1000)
    elif path == "/tokens":
        if set(body) not in ({"role","token","day"},{"team_id","token","day"}): fail(422,"validation_failed","Invalid token request fields")
        string_field(body,"token",nonempty=True); int_field(body,"day",0,2**63-1)
        if "role" in body and body["role"] not in ("feed","scanner"): fail(422,"validation_failed","role must be feed or scanner")
        if "team_id" in body: string_field(body,"team_id",IDENT)
    elif path == "/plans":
        obj(body,("day","slots")); int_field(body,"day",0,2**63-1); int_field(body,"slots",0,1000)
    elif path == "/yanks":
        if set(body) not in ({"package","version","day"},{"ecosystem","package","version","day"}): fail(422,"validation_failed","Invalid yank fields")
        eco=request_ecosystem(body); string_field(body,"package",NAME); parse_version(string_field(body,"version"),eco); int_field(body,"day",0,2**63-1)
    elif path == "/freezes":
        obj(body,("deployment_id","from","until","day")); string_field(body,"deployment_id",IDENT)
        day=int_field(body,"day",0,2**63-1); start=int_field(body,"from",0,2**63-1); end=int_field(body,"until",0,2**63-1)
        if start<day or end<start: fail(422,"validation_failed","Invalid freeze interval")
    elif path.endswith("/exploited"):
        if set(body) not in ({"day"},{"day","since"}): fail(422,"validation_failed","Invalid exploit fields")
        day=int_field(body,"day",0,2**63-1)
        if "since" in body: int_field(body,"since",0,day)
    elif re.fullmatch(r"/advisories/[^/]+/amendments",path):
        if set(body)-{"day","ranges","severity"} or "day" not in body or not ({"ranges","severity"}&set(body)):
            fail(422,"validation_failed","Invalid amendment fields")
        int_field(body,"day",0,2**63-1)
        if "severity" in body: int_field(body,"severity",0,100)
        if "ranges" in body:
            if not isinstance(body["ranges"],list) or not 1<=len(body["ranges"])<=10: fail(422,"validation_failed","Invalid ranges")
            if state is not None:
                aid=re.fullmatch(r"/advisories/([^/]+)/amendments",path).group(1)
                for r in body["ranges"]: validate_range(r,state["advisories"][aid]["ecosystem"])
    elif re.fullmatch(r"/advisories/[^/]+/withdrawal",path):
        obj(body,("day",)); int_field(body,"day",0,2**63-1)
    elif path == "/acceptances":
        obj(body,("deployment_id","advisory_id","until","day")); string_field(body,"deployment_id",IDENT); string_field(body,"advisory_id",IDENT)
        day=int_field(body,"day",0,2**63-1); until=int_field(body,"until",0,2**63-1)
        if until<day: fail(422,"validation_failed","Invalid acceptance interval")
    elif path.endswith("/scans"):
        obj(body,("day","packages")); int_field(body,"day",0,2**63-1)
        if not isinstance(body["packages"],list): fail(422,"validation_failed","packages must be a list")
        seen=set()
        for x in body["packages"]:
            if not isinstance(x,dict) or set(x) not in ({"package","version"},{"ecosystem","package","version"}): fail(422,"validation_failed","Invalid scan package fields")
            eco=request_ecosystem(x); p=string_field(x,"package",NAME); parse_version(string_field(x,"version"),eco); key=package_key(eco,p)
            if key in seen: fail(422,"validation_failed","Duplicate package")
            seen.add(key)
    elif path.endswith("/changes"):
        if set(body)-{"day","criticality","windows"} or "day" not in body or not ("criticality" in body or "windows" in body): fail(422,"validation_failed","Invalid deployment change")
        int_field(body,"day",0,2**63-1)
        if "criticality" in body: int_field(body,"criticality",1,5)
        if "windows" in body and not windows_valid(body["windows"]): fail(422,"validation_failed","Invalid windows")


def handle(state, method, path, query, headers, body):
    if method == "GET" and path == "/health":
        return 200, {"status": "ok"}
    if path == "/_test/reset" and method == "POST":
        new_state = validate_reset(body)
        state.clear(); state.update(new_state)
        return 204, None
    if path == "/_test/export" and method == "GET":
        exported=copy.deepcopy(state)
        return 200, {"format": 4, "state": exported, "checksum": state_digest(exported)}
    if path == "/_test/import" and method == "POST":
        if not isinstance(body, dict) or set(body)!={"format","state","checksum"} or body.get("format") not in (1,2,3,4) or not isinstance(body.get("state"), dict):
            fail(422, "validation_failed", "Invalid exported state")
        candidate = body["state"]
        stage4_keys=set(empty_state())
        stage3_keys=stage4_keys-{"journal","sequence","acceptances"}
        stage2_keys=stage3_keys-{"initial_deployments","timeline","history_floor"}
        stage1_keys=stage2_keys-{"yanks","freezes"}
        expected=stage1_keys if body["format"]==1 else stage2_keys if body["format"]==2 else stage3_keys if body["format"]==3 else stage4_keys
        if set(candidate) != expected or not isinstance(candidate.get("teams"), dict) or not isinstance(candidate.get("deployments"), dict):
            fail(422, "validation_failed", "Invalid exported state")
        try:
            json.dumps(candidate, allow_nan=False)
            json.loads(json.dumps(candidate))
        except (ValueError, TypeError):
            fail(422, "validation_failed", "Invalid exported state")
        digest=stage1_state_digest(candidate) if body["format"]==1 else stage2_state_digest(candidate) if body["format"]==2 else stage3_state_digest(candidate) if body["format"]==3 else state_digest(candidate)
        if not isinstance(body["checksum"],str) or not hmac.compare_digest(body["checksum"],digest):
            fail(422,"validation_failed","Export checksum does not match")
        if body["format"]==1: candidate=migrate_stage1_state(candidate)
        elif body["format"]==2: candidate=migrate_stage2_state(candidate)
        elif body["format"]==3: candidate=migrate_stage3_state(candidate)
        state.clear(); state.update(copy.deepcopy(candidate))
        return 204, None
    if method=="GET" and path=="/dashboard":
        with open(os.path.join(os.path.dirname(__file__),"dashboard.html"),encoding="utf8") as f:
            return 200,f.read()

    # Match a route and determine authority before validating path ids or body.
    known = (method == "POST" and path in ("/tokens", "/releases", "/advisories", "/plans", "/yanks", "/freezes", "/acceptances")) or \
        (method == "GET" and path in ("/exposures", "/summary")) or \
        (method == "GET" and re.fullmatch(r"/advisories/[^/]+", path)) or \
        (method == "POST" and re.fullmatch(r"/advisories/[^/]+/exploited", path)) or \
        (method == "POST" and re.fullmatch(r"/advisories/[^/]+/(amendments|withdrawal)", path)) or \
        (method == "GET" and re.fullmatch(r"/deployments/[^/]+", path)) or \
        (method == "POST" and re.fullmatch(r"/deployments/[^/]+/(scans|changes)", path))
    if not known:
        fail(404, "not_found", "Unknown endpoint")
    if path == "/exposures":
        allowed = ("ops", "team")
    elif path in ("/tokens", "/plans", "/summary") or path.startswith("/deployments/") and path.endswith("/changes") or path.startswith("/advisories/") and method == "GET":
        allowed = ("ops",)
    elif path in ("/releases", "/advisories", "/yanks") or path.endswith(("/exploited","/amendments","/withdrawal")):
        allowed = ("feed",)
    elif path in ("/freezes","/acceptances"):
        allowed = ("ops","team")
    elif path.endswith("/scans"):
        allowed = ("scanner",)
    else:
        allowed = ("team", "ops")
    caller, token = authorize(state, headers, allowed)
    # Validate path ids and caller-specific visibility before the body.
    did_match = re.fullmatch(r"/deployments/([^/]+)(?:/(scans|changes))?", path)
    aid_match = re.fullmatch(r"/advisories/([^/]+)(?:/(?:exploited|amendments|withdrawal))?", path)
    if did_match:
        did = did_match.group(1)
        if not IDENT.fullmatch(did) or did not in state["deployments"]:
            fail(404, "not_found", "Unknown deployment")
        d = state["deployments"][did]
        if isinstance(caller, dict) and d["team_id"] != caller["team_id"]:
            fail(404, "not_found", "Unknown deployment")
    if aid_match and aid_match.group(1) not in state["advisories"]:
        fail(404, "not_found", "Unknown advisory")
    # Body must be a JSON object for all API endpoints.
    validate_request_shape(method, path, body, state)

    idempotent = method == "POST" and (path in ("/tokens", "/releases", "/advisories", "/plans", "/yanks", "/freezes", "/acceptances") or path.endswith(("/exploited","/amendments","/withdrawal","/scans","/changes")))
    idem_key = headers.get("Idempotency-Key", "") if idempotent else ""
    if idempotent and (not 1 <= len(idem_key) <= 200):
        fail(422, "validation_failed", "A valid Idempotency-Key is required")
    idem_scope = ("team:" + caller["team_id"] if isinstance(caller, dict) else caller) + "\0" + idem_key
    body_text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    fingerprint = method + "\0" + path + "\0" + body_text
    if idempotent and idem_scope in state["idempotency"]:
        saved = state["idempotency"][idem_scope]
        if saved["fingerprint"] != fingerprint:
            fail(409, "idempotency_key_reuse", "Idempotency-Key was used for another request")
        return saved["status"], copy.deepcopy(saved["body"])

    is_late_scan = method=="POST" and path.endswith("/scans")
    if method == "POST" and isinstance(body,dict) and "day" in body and type(body["day"]) is int and (
            body["day"] < state["history_floor"] or
            (body["day"] < state["highest_day"] and (not is_late_scan or state["highest_day"]-body["day"]>14))):
        result=error(409,"stale_time","Request day is lower than the highest accepted day")
        if idempotent:
            state["idempotency"][idem_scope]={"fingerprint":fingerprint,"status":result[0],"body":result[1]}
        raise ApiError(409,"stale_time","Request day is lower than the highest accepted day")

    try:
        state["_current_seq"] = state["sequence"] + 1
        result = dispatch(state, method, path, query, body, caller)
        status, payload = result
        if status in (200, 201):
            day = body.get("day") if isinstance(body, dict) else None
            if type(day) is int:
                state["highest_day"] = max(state["highest_day"], day)
                state["sequence"] += 1
                state["journal"].append({"seq":state["sequence"],"day":day,"path":path,"body":copy.deepcopy(body)})
        if idempotent:
            state["idempotency"][idem_scope] = {"fingerprint": fingerprint, "status": status, "body": payload}
        state.pop("_current_seq",None)
        return result
    except ApiError as exc:
        state.pop("_current_seq",None)
        result = error(exc.status, exc.code, exc.message)
        if idempotent:
            state["idempotency"][idem_scope] = {"fingerprint": fingerprint, "status": result[0], "body": result[1]}
        raise


def dispatch(state, method, path, query, body, caller):
    if method == "POST" and path == "/tokens":
        fields = set(body)
        if fields not in ({"role", "token", "day"}, {"team_id", "token", "day"}):
            fail(422, "validation_failed", "Invalid token request fields")
        day = int_field(body, "day", 0, 2**63-1)
        tok = string_field(body, "token", nonempty=True)
        all_tokens = set(state["used_tokens"]) | {state["feed_token"], state["scanner_token"], state["ops_token"]}
        if tok in all_tokens:
            fail(409, "token_taken", "Token has already been used")
        if "team_id" in body:
            tid = string_field(body, "team_id", IDENT)
            if tid not in state["teams"]: fail(404, "not_found", "Unknown team")
            state["teams"][tid]["token"] = tok
            state["tokens"][tok] = {"team_id": tid}
            state["used_tokens"].append(tok)
            for old, value in list(state["tokens"].items()):
                if value.get("team_id") == tid and old != tok: state["tokens"].pop(old)
            return 200, {"token": {"team_id": tid, "day": day}}
        role = body["role"]
        if role not in ("feed", "scanner"): fail(422, "validation_failed", "role must be feed or scanner")
        state["used_tokens"].append(tok); state[role + "_token"] = tok
        return 200, {"token": {"role": role, "day": day}}
    if method=="POST" and path=="/yanks":
        eco=request_ecosystem(body); package=string_field(body,"package",NAME); version=string_field(body,"version"); day=int_field(body,"day",0,2**63-1)
        release=release_for(state,eco,package,version)
        if release is None: fail(409,"unknown_release","Package version is not released")
        if any(y["ecosystem"]==eco and y["package"]==package and version_compare(y["version"],release["version"],eco)==0 for y in state["yanks"]):
            fail(409,"already_yanked","Release already yanked")
        yank={"ecosystem":eco,"package":package,"version":release["version"],"day":day}
        state["yanks"].append(yank)
        return 200,{"yank":yank}
    if method=="POST" and path=="/freezes":
        did=body["deployment_id"]
        if did not in state["deployments"]: fail(404,"not_found","Unknown deployment")
        if isinstance(caller,dict) and state["deployments"][did]["team_id"]!=caller["team_id"]: fail(404,"not_found","Unknown deployment")
        freeze={"deployment_id":did,"from":body["from"],"until":body["until"],"day":body["day"]}
        state["freezes"].append(freeze)
        return 201,{"freeze":freeze}
    if method == "POST" and path == "/releases":
        eco=request_ecosystem(body); package = string_field(body,"package",NAME); version = string_field(body,"version"); parse_version(version,eco); day=int_field(body,"day",0,2**63-1)
        if released(state, eco,package, version): fail(409,"already_released","Package version already released")
        requires=body.get("requires",[])
        if not isinstance(requires,list) or len(requires)>10: fail(422,"validation_failed","Invalid requirements")
        seen=set(); normalized=[]
        for req in requires:
            if not isinstance(req,dict) or set(req)!={"package","range"}: fail(422,"validation_failed","Invalid requirement")
            dep=string_field(req,"package",NAME)
            if dep==package or dep in seen: fail(422,"validation_failed","Duplicate or self requirement")
            seen.add(dep); normalized.append({"package":dep,"range":validate_range(req["range"],eco)})
        release={"ecosystem":eco,"package":package,"version":version,"day":day,"requires":normalized}
        state["releases"].append(release)
        state["releases"].sort(key=lambda r:(r["ecosystem"],r["package"]))
        return 201,{"release":release}
    if method == "POST" and path == "/advisories":
        eco=request_ecosystem(body); aid=string_field(body,"advisory_id",IDENT); package=string_field(body,"package",NAME); day=int_field(body,"day",0,2**63-1)
        if aid in state["advisories"]: fail(409,"already_exists","Advisory already exists")
        if not isinstance(body["ranges"],list) or not 1<=len(body["ranges"])<=10: fail(422,"validation_failed","Invalid ranges")
        ranges=[validate_range(r,eco) for r in body["ranges"]]
        severity=int_field(body,"severity",0,100); likelihood=int_field(body,"likelihood",0,1000)
        a={"advisory_id":aid,"ecosystem":eco,"package":package,"ranges":ranges,"severity":severity,"likelihood":likelihood,"published_day":day,"exploited_day":None,"amended_day":None,"withdrawn_day":None}
        state["advisories"][aid]=a
        state["timeline"].append({"type":"advisory","day":day,"seq":state["_current_seq"],"advisory_id":aid,"record":copy.deepcopy(a)})
        refresh_exposures(state,day)
        return 201,{"advisory":a}
    if method == "POST" and path.endswith("/exploited"):
        aid=path.split("/")[2]; day=int_field(body,"day",0,2**63-1); since=int_field(body,"since",0,day) if "since" in body else day; a=state["advisories"][aid]
        if a.get("withdrawn_day") is not None: fail(409,"withdrawn","Advisory was withdrawn")
        if since<a["published_day"]: fail(409,"before_publication","Exploit date is before publication")
        if a["exploited_day"] is not None: fail(409,"already_exploited","Advisory already flagged")
        a["exploited_day"]=since
        state["timeline"].append({"type":"exploit","day":since,"request_day":day,"seq":state["_current_seq"],"advisory_id":aid,"exploited_day":since})
        return 200,{"advisory":a}
    if method=="POST" and (path.endswith("/amendments") or path.endswith("/withdrawal")):
        aid=path.split("/")[2]; a=state["advisories"][aid]; day=int_field(body,"day",0,2**63-1)
        if a.get("withdrawn_day") is not None: fail(409,"withdrawn","Advisory was withdrawn")
        if path.endswith("/withdrawal"):
            a["withdrawn_day"]=day
            state["timeline"].append({"type":"withdrawal","day":day,"seq":state["_current_seq"],"advisory_id":aid})
        else:
            if "ranges" in body:
                if not isinstance(body["ranges"],list) or not 1<=len(body["ranges"])<=10: fail(422,"validation_failed","Invalid ranges")
                a["ranges"]=[validate_range(r,a["ecosystem"]) for r in body["ranges"]]
            if "severity" in body: a["severity"]=int_field(body,"severity",0,100)
            a["amended_day"]=day
            state["timeline"].append({"type":"amendment","day":day,"seq":state["_current_seq"],"advisory_id":aid,"ranges":copy.deepcopy(a["ranges"]),"severity":a["severity"]})
        refresh_exposures(state,day)
        return 200,{"advisory":a}
    if method == "GET" and path.startswith("/advisories/"):
        return 200,{"advisory":state["advisories"][path.split("/")[2]]}
    if method == "POST" and path.endswith("/scans"):
        did=path.split("/")[2]; obj(body,("day","packages")); day=int_field(body,"day",0,2**63-1)
        if not isinstance(body["packages"],list): fail(422,"validation_failed","packages must be a list")
        packages={}
        for x in body["packages"]:
            eco=request_ecosystem(x); p=string_field(x,"package",NAME); v=string_field(x,"version"); parse_version(v,eco)
            key=package_key(eco,p)
            if key in packages: fail(422,"validation_failed","Duplicate package")
            packages[key]=v
        if any(not released(state,key.split("\0",1)[0],key.split("\0",1)[1],v) for key,v in packages.items()): fail(409,"unknown_release","Package version is not released")
        d=state["deployments"][did]
        if d["last_scan_day"] is None or day>=d["last_scan_day"]:
            d["packages"]=packages; d["last_scan_day"]=day
        state["scans"].append({"deployment_id":did,"day":day,"packages":packages})
        state["timeline"].append({"type":"scan","day":day,"seq":state["_current_seq"],"deployment_id":did,"packages":copy.deepcopy(packages)})
        refresh_exposures(state,day)
        return 200,{"deployment":deployment_view(state,did)}
    if method == "GET" and path.startswith("/deployments/"):
        did=path.split("/")[2]
        day=query_day(query,state)
        source=historical_state(state,day) if day is not None else state
        return 200,{"deployment":deployment_view(source,did)}
    if method == "POST" and path.endswith("/changes"):
        did=path.split("/")[2]
        if not isinstance(body,dict) or "day" not in body or set(body)-{"day","criticality","windows"} or not ("criticality" in body or "windows" in body): fail(422,"validation_failed","Invalid deployment change")
        day=int_field(body,"day",0,2**63-1); d=state["deployments"][did]
        if "criticality" in body: d["criticality"]=int_field(body,"criticality",1,5)
        if "windows" in body:
            if not windows_valid(body["windows"]): fail(422,"validation_failed","Invalid windows")
            d["windows"]=sorted(body["windows"])
        state["changes"].append({"deployment_id":did,"day":day,"criticality":d["criticality"],"windows":d["windows"]})
        state["timeline"].append({"type":"change","day":day,"seq":state["_current_seq"],"deployment_id":did,"criticality":d["criticality"],"windows":copy.deepcopy(d["windows"])})
        return 200,{"deployment":deployment_view(state,did)}
    if method=="POST" and path=="/acceptances":
        did=body["deployment_id"]; aid=body["advisory_id"]; day=body["day"]; until=body["until"]
        if did not in state["deployments"]: fail(404,"not_found","Unknown deployment")
        if isinstance(caller,dict) and state["deployments"][did]["team_id"]!=caller["team_id"]: fail(404,"not_found","Unknown deployment")
        current=exposure_rows(state,state["highest_day"])
        if not any(x["deployment_id"]==did and x["advisory_id"]==aid for x in current): fail(409,"not_exposed","Deployment has no open exposure to advisory")
        acceptance={"deployment_id":did,"advisory_id":aid,"from":day,"until":until}
        state["acceptances"].append(acceptance)
        state["timeline"].append({"type":"acceptance","day":day,"seq":state["_current_seq"],"acceptance":copy.deepcopy(acceptance)})
        return 201,{"acceptance":acceptance}
    if method == "GET" and path == "/exposures":
        dep=query.get("deployment_id",[None])[0]; limit_raw=query.get("limit",["100"])[0]; after=query.get("after",[None])[0]
        eco_filter=query.get("ecosystem",[""])[0]
        if eco_filter and eco_filter not in ECOSYSTEMS: fail(422,"validation_failed","Invalid ecosystem")
        if dep is not None:
            if not IDENT.fullmatch(dep) or dep not in state["deployments"] or isinstance(caller,dict) and state["deployments"][dep]["team_id"]!=caller["team_id"]: fail(404,"not_found","Unknown deployment")
        try: limit=int(limit_raw)
        except ValueError: fail(422,"validation_failed","Invalid limit")
        if not 1<=limit<=500: fail(422,"validation_failed","Invalid limit")
        if after is not None:
            parts=after.split("/")
            if len(parts)!=2 or not all(IDENT.fullmatch(part) for part in parts): fail(422,"validation_failed","Invalid cursor")
        day=query_day(query,state)
        known=query_known(query,state,day)
        source=historical_state(state,day,known) if day is not None else state
        rows=exposure_rows(source)
        if isinstance(caller,dict): rows=[e for e in rows if source["deployments"][e["deployment_id"]]["team_id"]==caller["team_id"]]
        if dep is not None: rows=[e for e in rows if e["deployment_id"]==dep]
        if eco_filter: rows=[e for e in rows if e["ecosystem"]==eco_filter]
        if after is not None: rows=[e for e in rows if (e["deployment_id"],e["advisory_id"])>tuple(parts)]
        return 200,{"exposures":rows[:limit],"has_more":len(rows)>limit}
    if method == "GET" and path == "/summary":
        as_of=query_day(query,state)
        known=query_known(query,state,as_of)
        source=historical_state(state,as_of,known) if as_of is not None else state
        rows=exposure_rows(source); day=source["highest_day"]
        risk=0; overdue=0; exploited=0
        for e in rows:
            a=source["advisories"][e["advisory_id"]]; d=source["deployments"][e["deployment_id"]]
            overdue += bool(e["overdue"]); exploited += a["exploited_day"] is not None and a["exploited_day"]<=day
            risk += exposure_weight(source,e,day)
        return 200,{"day":day,"open_exposures":len(rows),"overdue":overdue,"exploited_open":exploited,"risk":risk}
    if method == "POST" and path == "/plans":
        obj(body,("day","slots")); day=int_field(body,"day",0,2**63-1); slots=int_field(body,"slots",0,1000)
        if str(day) in state["plans"]: fail(409,"already_planned","A plan already exists for that day")
        rows=[e for e in exposure_rows(state,day) if e["accepted_until"] is None]
        rows.sort(key=lambda e:(-exposure_weight(state,e,day),e["deployment_id"],e["advisory_id"]))
        eligible={did for did,d in state["deployments"].items() if day%7 in d["windows"] and
            not any(f["deployment_id"]==did and f["from"]<=day<=f["until"] for f in state["freezes"])}
        chosen=[]
        while slots and rows:
            added=False
            # First pass follows the ranked exposure list, adding one eligible upgrade at a time.
            for exposure in rows:
                did=exposure["deployment_id"]
                if did not in eligible:
                    continue
                eco=exposure.get("ecosystem","plain"); package=exposure["package"]
                pkey=package_key(eco,package); current=state["deployments"][did]["packages"].get(pkey)
                if current is None or any(u["deployment_id"]==did and package_key(u["ecosystem"],u["package"])==pkey for u in chosen):
                    continue
                for release in newer_releases(state,eco,package,current):
                    version=release["version"]
                    if not closes_exposure(state,exposure,version):
                        continue
                    addition={"deployment_id":did,"ecosystem":eco,"package":package,"version":version}
                    if not _can_add_slots(chosen,[addition],slots):
                        continue
                    proposed={package_key(u["ecosystem"],u["package"]):u["version"] for u in chosen if u["deployment_id"]==did}
                    proposed[pkey]=version
                    if not valid_upgrade_set(state,did,proposed):
                        continue
                    chosen.append(addition)
                    rows=[e for e in rows if not (e["deployment_id"]==did and package_key(e.get("ecosystem","plain"),e["package"])==pkey and closes_exposure(state,e,version))]
                    added=True
                    break
                if added:
                    break
            if added:
                rows.sort(key=lambda e:(-exposure_weight(state,e,day),e["deployment_id"],e["advisory_id"]))
                continue
            # No individual upgrade fits. Find the first exposure closed by the smallest valid set.
            for exposure in rows:
                did=exposure["deployment_id"]
                if did not in eligible:
                    continue
                bundle=find_closing_bundle(state,exposure,chosen,slots)
                if not bundle:
                    continue
                chosen.extend(bundle)
                for upgrade in bundle:
                    pkey=package_key(upgrade["ecosystem"],upgrade["package"])
                    rows=[e for e in rows if not (e["deployment_id"]==did and package_key(e.get("ecosystem","plain"),e["package"])==pkey and closes_exposure(state,e,upgrade["version"]))]
                added=True
                break
            if not added:
                break
        plan={"day":day,"slots":slots,"upgrades":chosen}; state["plans"][str(day)]=plan
        return 201,{"plan":plan}
    fail(404,"not_found","Unknown endpoint")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args), flush=True)
    def respond(self, status, payload):
        if status == 204:
            self.send_response(status); self.send_header("Content-Length","0"); self.end_headers(); return
        if isinstance(payload,str):
            raw=payload.encode("utf8"); content_type="text/html; charset=utf-8"
        else:
            raw=json.dumps(payload,separators=(",",":"),ensure_ascii=False).encode(); content_type="application/json"
        self.send_response(status); self.send_header("Content-Type",content_type); self.send_header("Content-Length",str(len(raw))); self.end_headers()
        try: self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError): pass
    def do_GET(self): self.run_request()
    def do_POST(self): self.run_request()
    def run_request(self):
        global STATE
        parts=urlsplit(self.path); path=parts.path; query=parse_qs(parts.query,keep_blank_values=True)
        body=None
        if self.command=="POST":
            try:
                n=int(self.headers.get("Content-Length","0"))
                if n<0 or n>10_000_000: raise ValueError()
                body=json.loads(self.rfile.read(n).decode("utf8"))
            except (ValueError,UnicodeDecodeError,json.JSONDecodeError):
                body=MalformedBody()
        with LOCK:
            before=STATE
            candidate=copy.deepcopy(before) if self.command == "POST" else before
            try:
                status,payload=handle(candidate,self.command,path,query,self.headers,body)
                if candidate != before:
                    persist(candidate)
                    STATE=candidate
                self.respond(status,payload)
            except ApiError as exc:
                if candidate != before:
                    persist(candidate)
                    STATE=candidate
                self.respond(*error(exc.status,exc.code,exc.message))
            except Exception as exc:
                print("request failure: %r" % (exc,),flush=True)
                self.respond(*error(500,"internal_error","Internal server error"))


class ExposureHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    daemon_threads = True


if __name__ == "__main__":
    ExposureHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

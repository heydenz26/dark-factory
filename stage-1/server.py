#!/usr/bin/env python3
"""Exposure Stage 1 HTTP API. Standard-library only."""
import copy
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = int(os.environ.get("PORT", "8080"))
DATA_FILE = os.environ.get("DATA_FILE", "/data/exposure.json")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
IDENT = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VERSION = re.compile(r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$")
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
            "highest_day": 0, "idempotency": {}}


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
        dfd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def state_digest(state):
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


def parse_version(v):
    if not isinstance(v, str) or not VERSION.fullmatch(v):
        fail(422, "validation_failed", "Invalid version")
    return tuple(int(p) for p in v.split("."))


def validate_range(r):
    obj(r, ("introduced", "fixed"))
    intro, fixed = r["introduced"], r["fixed"]
    iv = None if intro is None else parse_version(intro)
    fv = None if fixed is None else parse_version(fixed)
    if iv is not None and fv is not None and iv >= fv:
        fail(422, "validation_failed", "Range introduced must be older than fixed")
    return {"introduced": intro, "fixed": fixed}


def in_range(version, r):
    v = parse_version(version)
    return (r["introduced"] is None or v >= parse_version(r["introduced"])) and \
           (r["fixed"] is None or v < parse_version(r["fixed"]))


def released(state, package, version):
    return any(r["package"] == package and r["version"] == version for r in state["releases"])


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
    return {"deployment_id": did, "team_id": d["team_id"], "criticality": d["criticality"],
            "windows": d["windows"],
            "packages": [{"package": p, "version": runs[p]} for p in sorted(runs)],
            "last_scan_day": d["last_scan_day"]}


def exposure_delay(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def refresh_exposures(state, day):
    should = {}
    for did, d in state["deployments"].items():
        for aid, a in state["advisories"].items():
            v = d["packages"].get(a["package"])
            if v is not None and any(in_range(v, r) for r in a["ranges"]):
                key = did + "\0" + aid
                should[key] = (did, aid, a["package"], v, a)
    for key in list(state["exposures"]):
        if key not in should:
            old = state["exposures"].pop(key)
            old["closed_day"] = day
            state["closed_exposures"].append(old)
    for key, (did, aid, package, version, adv) in should.items():
        if key in state["exposures"]:
            state["exposures"][key]["version"] = version
        else:
            opened = max(day, adv["published_day"])
            state["exposures"][key] = {"deployment_id": did, "advisory_id": aid,
                "package": package, "version": version, "opened_day": opened,
                "fix_by": opened + exposure_delay(adv["severity"])}


def exposure_rows(state):
    rows = []
    day = state["highest_day"]
    for e in state["exposures"].values():
        a = state["advisories"][e["advisory_id"]]
        rows.append({**e, "exploited": a["exploited_day"] is not None,
                     "overdue": day > e["fix_by"]})
    return sorted(rows, key=lambda e: (e["deployment_id"], e["advisory_id"]))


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
    return s


def check_body_endpoint(method, path, body):
    if method != "POST" or path.startswith("/_test/"):
        return
    if path not in ("/releases", "/advisories", "/tokens", "/plans") and not re.fullmatch(r"/advisories/[^/]+/exploited|/deployments/[^/]+/(scans|changes)", path):
        return
    # Format and length are checked after authorization and path-id validation by dispatch.


class MalformedBody:
    pass


def validate_request_shape(method, path, body):
    """Validate body syntax before idempotency and stale-time processing."""
    if method != "POST" or path.startswith("/_test/"):
        return
    if isinstance(body, MalformedBody) or not isinstance(body, dict):
        fail(422, "validation_failed", "Malformed JSON body")
    if path == "/releases":
        obj(body,("package","version","day")); string_field(body,"package",NAME); parse_version(string_field(body,"version")); int_field(body,"day",0,2**63-1)
    elif path == "/advisories":
        obj(body,("advisory_id","package","ranges","severity","likelihood","day")); string_field(body,"advisory_id",IDENT); string_field(body,"package",NAME); int_field(body,"day",0,2**63-1)
        if not isinstance(body["ranges"],list) or not 1<=len(body["ranges"])<=10: fail(422,"validation_failed","Invalid ranges")
        for r in body["ranges"]: validate_range(r)
        int_field(body,"severity",0,100); int_field(body,"likelihood",0,1000)
    elif path == "/tokens":
        if set(body) not in ({"role","token","day"},{"team_id","token","day"}): fail(422,"validation_failed","Invalid token request fields")
        string_field(body,"token",nonempty=True); int_field(body,"day",0,2**63-1)
        if "role" in body and body["role"] not in ("feed","scanner"): fail(422,"validation_failed","role must be feed or scanner")
        if "team_id" in body: string_field(body,"team_id",IDENT)
    elif path == "/plans":
        obj(body,("day","slots")); int_field(body,"day",0,2**63-1); int_field(body,"slots",0,1000)
    elif path.endswith("/exploited"):
        obj(body,("day",)); int_field(body,"day",0,2**63-1)
    elif path.endswith("/scans"):
        obj(body,("day","packages")); int_field(body,"day",0,2**63-1)
        if not isinstance(body["packages"],list): fail(422,"validation_failed","packages must be a list")
        seen=set()
        for x in body["packages"]:
            obj(x,("package","version")); p=string_field(x,"package",NAME); parse_version(string_field(x,"version"))
            if p in seen: fail(422,"validation_failed","Duplicate package")
            seen.add(p)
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
        return 200, {"format": 1, "state": exported, "checksum": state_digest(exported)}
    if path == "/_test/import" and method == "POST":
        if not isinstance(body, dict) or set(body)!={"format","state","checksum"} or body.get("format") != 1 or not isinstance(body.get("state"), dict):
            fail(422, "validation_failed", "Invalid exported state")
        candidate = body["state"]
        if set(candidate) != set(empty_state()) or not isinstance(candidate.get("teams"), dict) or not isinstance(candidate.get("deployments"), dict):
            fail(422, "validation_failed", "Invalid exported state")
        try:
            json.dumps(candidate, allow_nan=False)
            json.loads(json.dumps(candidate))
        except (ValueError, TypeError):
            fail(422, "validation_failed", "Invalid exported state")
        if not isinstance(body["checksum"],str) or not hmac.compare_digest(body["checksum"],state_digest(candidate)):
            fail(422,"validation_failed","Export checksum does not match")
        state.clear(); state.update(copy.deepcopy(candidate))
        return 204, None

    # Match a route and determine authority before validating path ids or body.
    known = (method == "POST" and path in ("/tokens", "/releases", "/advisories", "/plans")) or \
        (method == "GET" and path in ("/exposures", "/summary")) or \
        (method == "GET" and re.fullmatch(r"/advisories/[^/]+", path)) or \
        (method == "POST" and re.fullmatch(r"/advisories/[^/]+/exploited", path)) or \
        (method == "GET" and re.fullmatch(r"/deployments/[^/]+", path)) or \
        (method == "POST" and re.fullmatch(r"/deployments/[^/]+/(scans|changes)", path))
    if not known:
        fail(404, "not_found", "Unknown endpoint")
    if path == "/exposures":
        allowed = ("ops", "team")
    elif path in ("/tokens", "/plans", "/summary") or path.startswith("/deployments/") and path.endswith("/changes") or path.startswith("/advisories/") and method == "GET":
        allowed = ("ops",)
    elif path in ("/releases", "/advisories") or path.endswith("/exploited"):
        allowed = ("feed",)
    elif path.endswith("/scans"):
        allowed = ("scanner",)
    else:
        allowed = ("team", "ops")
    caller, token = authorize(state, headers, allowed)
    # Validate path ids and caller-specific visibility before the body.
    did_match = re.fullmatch(r"/deployments/([^/]+)(?:/(scans|changes))?", path)
    aid_match = re.fullmatch(r"/advisories/([^/]+)(?:/exploited)?", path)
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
    validate_request_shape(method, path, body)

    idempotent = method == "POST" and (path in ("/tokens", "/releases", "/advisories", "/plans") or path.endswith("/exploited") or path.endswith("/scans") or path.endswith("/changes"))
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

    if method == "POST" and isinstance(body,dict) and "day" in body and type(body["day"]) is int and body["day"] < state["highest_day"]:
        result=error(409,"stale_time","Request day is lower than the highest accepted day")
        if idempotent:
            state["idempotency"][idem_scope]={"fingerprint":fingerprint,"status":result[0],"body":result[1]}
        raise ApiError(409,"stale_time","Request day is lower than the highest accepted day")

    # Snapshot enables refusals and unexpected exceptions to leave business state unchanged.
    before = copy.deepcopy(state)
    try:
        result = dispatch(state, method, path, query, body, caller)
        status, payload = result
        if status in (200, 201):
            day = body.get("day") if isinstance(body, dict) else None
            if type(day) is int:
                state["highest_day"] = max(state["highest_day"], day)
        if idempotent:
            state["idempotency"][idem_scope] = {"fingerprint": fingerprint, "status": status, "body": payload}
        persist(state)
        return result
    except ApiError as exc:
        state.clear(); state.update(before)
        result = error(exc.status, exc.code, exc.message)
        if idempotent:
            state["idempotency"][idem_scope] = {"fingerprint": fingerprint, "status": result[0], "body": result[1]}
            persist(state)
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
    if method == "POST" and path == "/releases":
        obj(body, ("package", "version", "day")); package = string_field(body,"package",NAME); version = string_field(body,"version"); parse_version(version); day=int_field(body,"day",0,2**63-1)
        if released(state, package, version): fail(409,"already_released","Package version already released")
        state["releases"].append({"package":package,"version":version,"day":day})
        state["releases"].sort(key=lambda r:(r["package"],parse_version(r["version"])))
        return 201,{"release":{"package":package,"version":version,"day":day}}
    if method == "POST" and path == "/advisories":
        obj(body,("advisory_id","package","ranges","severity","likelihood","day")); aid=string_field(body,"advisory_id",IDENT); package=string_field(body,"package",NAME); day=int_field(body,"day",0,2**63-1)
        if aid in state["advisories"]: fail(409,"already_exists","Advisory already exists")
        if not isinstance(body["ranges"],list) or not 1<=len(body["ranges"])<=10: fail(422,"validation_failed","Invalid ranges")
        ranges=[validate_range(r) for r in body["ranges"]]
        severity=int_field(body,"severity",0,100); likelihood=int_field(body,"likelihood",0,1000)
        a={"advisory_id":aid,"package":package,"ranges":ranges,"severity":severity,"likelihood":likelihood,"published_day":day,"exploited_day":None}
        state["advisories"][aid]=a; refresh_exposures(state,day)
        return 201,{"advisory":a}
    if method == "POST" and path.endswith("/exploited"):
        aid=path.split("/")[2]; obj(body,("day",)); day=int_field(body,"day",0,2**63-1); a=state["advisories"][aid]
        if a["exploited_day"] is not None: fail(409,"already_exploited","Advisory already flagged")
        a["exploited_day"]=day; return 200,{"advisory":a}
    if method == "GET" and path.startswith("/advisories/"):
        return 200,{"advisory":state["advisories"][path.split("/")[2]]}
    if method == "POST" and path.endswith("/scans"):
        did=path.split("/")[2]; obj(body,("day","packages")); day=int_field(body,"day",0,2**63-1)
        if not isinstance(body["packages"],list): fail(422,"validation_failed","packages must be a list")
        packages={}
        for x in body["packages"]:
            obj(x,("package","version")); p=string_field(x,"package",NAME); v=string_field(x,"version"); parse_version(v)
            if p in packages: fail(422,"validation_failed","Duplicate package")
            packages[p]=v
        if any(not released(state,p,v) for p,v in packages.items()): fail(409,"unknown_release","Package version is not released")
        d=state["deployments"][did]; d["packages"]=packages; d["last_scan_day"]=day
        state["scans"].append({"deployment_id":did,"day":day,"packages":packages}); refresh_exposures(state,day)
        return 200,{"deployment":deployment_view(state,did)}
    if method == "GET" and path.startswith("/deployments/"):
        did=path.split("/")[2]; return 200,{"deployment":deployment_view(state,did)}
    if method == "POST" and path.endswith("/changes"):
        did=path.split("/")[2]
        if not isinstance(body,dict) or "day" not in body or set(body)-{"day","criticality","windows"} or not ("criticality" in body or "windows" in body): fail(422,"validation_failed","Invalid deployment change")
        day=int_field(body,"day",0,2**63-1); d=state["deployments"][did]
        if "criticality" in body: d["criticality"]=int_field(body,"criticality",1,5)
        if "windows" in body:
            if not windows_valid(body["windows"]): fail(422,"validation_failed","Invalid windows")
            d["windows"]=sorted(body["windows"])
        state["changes"].append({"deployment_id":did,"day":day,"criticality":d["criticality"],"windows":d["windows"]})
        return 200,{"deployment":deployment_view(state,did)}
    if method == "GET" and path == "/exposures":
        dep=query.get("deployment_id",[None])[0]; limit_raw=query.get("limit",["100"])[0]; after=query.get("after",[None])[0]
        if dep is not None:
            if not IDENT.fullmatch(dep) or dep not in state["deployments"] or isinstance(caller,dict) and state["deployments"][dep]["team_id"]!=caller["team_id"]: fail(404,"not_found","Unknown deployment")
        try: limit=int(limit_raw)
        except ValueError: fail(422,"validation_failed","Invalid limit")
        if not 1<=limit<=500: fail(422,"validation_failed","Invalid limit")
        if after is not None:
            parts=after.split("/")
            if len(parts)!=2 or not all(IDENT.fullmatch(part) for part in parts): fail(422,"validation_failed","Invalid cursor")
        rows=exposure_rows(state)
        if isinstance(caller,dict): rows=[e for e in rows if state["deployments"][e["deployment_id"]]["team_id"]==caller["team_id"]]
        if dep is not None: rows=[e for e in rows if e["deployment_id"]==dep]
        if after is not None: rows=[e for e in rows if (e["deployment_id"],e["advisory_id"])>tuple(parts)]
        return 200,{"exposures":rows[:limit],"has_more":len(rows)>limit}
    if method == "GET" and path == "/summary":
        rows=exposure_rows(state); day=state["highest_day"]
        risk=0; overdue=0; exploited=0
        for e in rows:
            a=state["advisories"][e["advisory_id"]]; d=state["deployments"][e["deployment_id"]]
            overdue += day>e["fix_by"]; exploited += a["exploited_day"] is not None
            risk += d["criticality"]*a["severity"]*(10 if a["exploited_day"] is not None and a["exploited_day"]<=day else 1)*(5 if day>e["fix_by"] else 1)
        return 200,{"day":day,"open_exposures":len(rows),"overdue":overdue,"exploited_open":exploited,"risk":risk}
    if method == "POST" and path == "/plans":
        obj(body,("day","slots")); day=int_field(body,"day",0,2**63-1); slots=int_field(body,"slots",0,1000)
        if str(day) in state["plans"]: fail(409,"already_planned","A plan already exists for that day")
        rows=exposure_rows(state); chosen=[]; blocked=set();
        while len(chosen)<slots:
            best=None
            for d_id,d in state["deployments"].items():
                if day%7 not in d["windows"]: continue
                for package,version in d["packages"].items():
                    if (d_id,package) in blocked: continue
                    current=parse_version(version)
                    versions=sorted((parse_version(r["version"]),r["version"]) for r in state["releases"] if r["package"]==package and parse_version(r["version"])>current)
                    for _,candidate in versions:
                        benefit=0
                        for e in rows:
                            if e["deployment_id"]!=d_id or e["package"]!=package: continue
                            a=state["advisories"][e["advisory_id"]]
                            if any(in_range(candidate,r) for r in a["ranges"]): continue
                            benefit+=d["criticality"]*a["severity"]*(10 if a["exploited_day"] is not None and a["exploited_day"]<=day else 1)*(5 if day>e["fix_by"] else 1)
                        if benefit>0:
                            option=(benefit,d_id,package,candidate)
                            if best is None or option[0]>best[0] or option[0]==best[0] and option[1:3]<best[1:3]: best=option
                            break
            if best is None: break
            _,d_id,package,candidate=best
            chosen.append({"deployment_id":d_id,"package":package,"version":candidate}); blocked.add((d_id,package))
            # Remove exposures this selected upgrade closes before the next marginal choice.
            rows=[e for e in rows if not (e["deployment_id"]==d_id and e["package"]==package and
                any(in_range(candidate,r) for r in state["advisories"][e["advisory_id"]]["ranges"]))]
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
        raw=json.dumps(payload,separators=(",",":"),ensure_ascii=False).encode()
        self.send_response(status); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(raw))); self.end_headers()
        try: self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError): pass
    def do_GET(self): self.run_request()
    def do_POST(self): self.run_request()
    def run_request(self):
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
            before=copy.deepcopy(STATE)
            try:
                status,payload=handle(STATE,self.command,path,query,self.headers,body)
                persist(STATE)
                self.respond(status,payload)
            except ApiError as exc:
                # handle() handles idempotent refusal persistence; persist harmlessly for other paths too.
                if STATE != before: persist(STATE)
                self.respond(*error(exc.status,exc.code,exc.message))
            except Exception as exc:
                STATE.clear(); STATE.update(before)
                print("request failure: %r" % (exc,),flush=True)
                self.respond(*error(500,"internal_error","Internal server error"))


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

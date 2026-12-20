#!/usr/bin/env python3
"""Small local HTTP smoke suite; run with `python3 verify.py`."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))


def request(base, path, method="GET", data=None, token=None, key=None):
    headers = {}
    raw = None
    if data is not None:
        raw = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    req = urllib.request.Request(base + path, data=raw, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=2) as r:
            body = r.read()
            return r.status, json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        body = e.read()
        return e.code, json.loads(body) if body else None


def check(ok, detail):
    if not ok:
        raise AssertionError(detail)
    print("PASS " + detail)


def main():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as data_dir:
        statefile = os.path.join(data_dir, "state.json")
        env = dict(os.environ, PORT=str(port), DATA_FILE=statefile)
        proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "server.py")], env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        base = "http://127.0.0.1:%d" % port
        try:
            for _ in range(100):
                try:
                    if request(base, "/health")[0] == 200: break
                except OSError:
                    pass
                time.sleep(.05)
            check(request(base, "/health")[0] == 200, "health becomes ready")
            reset = {"teams":[{"team_id":"t1","token":"team-secret"}],
                "deployments":[{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3]}],
                "feed_token":"feed-secret","scanner_token":"scan-secret","ops_token":"ops-secret"}
            check(request(base,"/_test/reset","POST",reset)[0] == 204,"reset accepts valid state")
            check(request(base,"/releases","POST",{"package":"libz","version":"1.0.0","day":0},"feed-secret","r1")[0] == 201,"release is published")
            check(request(base,"/releases","POST",{"package":"libz","version":"1.0.0","day":0},"feed-secret","r1")[0] == 201,"retry returns original release response")
            check(request(base,"/advisories","POST",{"advisory_id":"A1","package":"libz","ranges":[{"introduced":"1.0.0","fixed":"1.2.0"}],"severity":75,"likelihood":120,"day":0},"feed-secret","a1")[0] == 201,"advisory is published")
            check(request(base,"/deployments/d1/scans","POST",{"day":1,"packages":[{"package":"libz","version":"1.0.0"}]},"scan-secret","s1")[0] == 200,"scan replaces deployment inventory")
            ex=request(base,"/exposures",token="team-secret")
            check(ex[0] == 200 and len(ex[1]["exposures"]) == 1 and ex[1]["exposures"][0]["fix_by"] == 31,"scan opens exposure with fix-by day")
            check(request(base,"/summary",token="ops-secret")[1]["risk"] == 225,"summary computes risk")
            check(request(base,"/releases","POST",{"package":"libz","version":"1.1.0","day":1},"feed-secret","r2")[0] == 201,"intermediate release is published")
            check(request(base,"/releases","POST",{"package":"libz","version":"1.2.0","day":1},"feed-secret","r3")[0] == 201,"fixed release is published")
            plan=request(base,"/plans","POST",{"day":3,"slots":1},"ops-secret","p1")
            check(plan[0] == 201 and plan[1]["plan"]["upgrades"] == [{"deployment_id":"d1","package":"libz","version":"1.2.0"}],"plan selects released fixing upgrade")
            check(request(base,"/releases","POST",{"package":"libz","version":"1.3.0","day":2},"feed-secret","stale")[0] == 409,"stale day is refused")
            exported=request(base,"/_test/export")
            check(exported[0] == 200,"state export is available")
            tampered=json.loads(json.dumps(exported[1])); tampered["state"]["highest_day"]+=1
            check(request(base,"/_test/import","POST",tampered)[0] == 422,"modified export is rejected")
            proc.kill(); proc.wait(timeout=2)
            proc=subprocess.Popen([sys.executable, os.path.join(ROOT,"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            for _ in range(100):
                try:
                    if request(base,"/health")[0] == 200: break
                except OSError: pass
                time.sleep(.05)
            check(request(base,"/plans","POST",{"day":3,"slots":1},"ops-secret","p1")==plan,"idempotency survives process restart")
            check(request(base,"/summary",token="ops-secret")[1]["day"] == 3,"highest accepted day survives restart")
            imported=request(base,"/_test/import","POST",exported[1])
            check(imported[0] == 204,"exported state imports")
            print("HTTP smoke suite passed")
        finally:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()


if __name__ == "__main__":
    main()

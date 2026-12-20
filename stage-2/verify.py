#!/usr/bin/env python3
"""Small local HTTP smoke suite; run with `python3 verify.py`."""
import json
import importlib.util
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


def page(base):
    with urllib.request.urlopen(base+"/dashboard",timeout=2) as r:
        return r.status,r.headers.get("Content-Type",""),r.read().decode()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]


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
            check(plan[0] == 201 and plan[1]["plan"]["upgrades"] == [{"deployment_id":"d1","ecosystem":"plain","package":"libz","version":"1.2.0"}],"plan selects released fixing upgrade")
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

            # The dashboard is served locally and contains the required browser selectors.
            page_status,page_type,html=page(base)
            required=["dashboard-token","dashboard-open","dashboard-refresh","dashboard-error","summary-day","summary-open-exposures","summary-overdue","summary-exploited-open","summary-risk","exposures-ecosystem","exposures"]
            check(page_status==200 and page_type.startswith("text/html") and all(('data-testid="'+x+'"') in html for x in required) and "https://" not in html,"self-hosted dashboard exposes required selectors")

            # Version text is validated and ordered by ecosystem-specific rules.
            spec=importlib.util.spec_from_file_location("stage2_api",os.path.join(ROOT,"server.py")); api=importlib.util.module_from_spec(spec); spec.loader.exec_module(api)
            version_vectors=[("plain","1.10.0","1.9.0",1),("wren","1.0.0-rc.10","1.0.0-rc.2",1),("wren","1.0.0+build.1","1.0.0+build.2",0),("heron","1.2","1.2.0",0),("heron","1.0.dev1","1.0a1",-1),("heron","1.0.post1","1.0",1),("crane","1.10","1.9",1),("crane","1.0~rc1","1.0",-1),("crane","1.0-2","1.0-1",1),("crane","1.0z","1.0.",-1)]
            for eco,a,b,want in version_vectors:
                got=api.version_compare(a,b,eco)
                check((got>0)-(got<0)==want,"%s version order %s vs %s"%(eco,a,b))

            # Ecosystem-qualified package identity, rows, grouped slots, yanks and freezes.
            reset2={"teams":[{"team_id":"t1","token":"team2"}],"deployments":[
                {"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0,3,4]},
                {"deployment_id":"d2","team_id":"t1","criticality":2,"windows":[0,3,4]}],
                "feed_token":"feed2","scanner_token":"scan2","ops_token":"ops2"}
            check(request(base,"/_test/reset","POST",reset2)[0]==204,"Stage 2 reset")
            def release(eco,pkg,ver,key):
                return request(base,"/releases","POST",{"ecosystem":eco,"package":pkg,"version":ver,"day":0},"feed2",key)
            wr=release("wren","libz","1.4.0-rc.2","wr1")
            check(wr[0]==201 and wr[1]["release"]["ecosystem"]=="wren","publish ecosystem-tagged Wren prerelease")
            check(release("wren","libz","1.4.0","wr2")[0]==201,"publish Wren final")
            check(release("wren","libz","1.4.1","wr3")[0]==201,"publish Wren later final")
            check(release("heron","libz","2.0","hr1")[0]==201 and release("heron","libz","2.1","hr2")[0]==201,"same package name has separate Heron releases")
            check(release("crane","libz","1.2~rc1","cr1")[0]==201 and release("crane","libz","1.2","cr2")[0]==201,"same package name has separate Crane releases")
            check(release("wren","libz","1.4.0+metadata","w4")[0]==409,"build metadata does not create another Wren release")
            check(request(base,"/releases","POST",{"ecosystem":"invalid","package":"bad","version":"1.0.0","day":0},"feed2","bad-eco")[0]==422,"reject invalid ecosystem")
            advw={"ecosystem":"wren","advisory_id":"W1","package":"libz","ranges":[{"introduced":"1.4.0-rc.1","fixed":"1.4.0"}],"severity":80,"likelihood":100,"day":0}
            advh={"ecosystem":"heron","advisory_id":"H1","package":"libz","ranges":[{"introduced":"2.0","fixed":"2.1"}],"severity":60,"likelihood":100,"day":0}
            check(request(base,"/advisories","POST",advw,"feed2","aw")[0]==201 and request(base,"/advisories","POST",advh,"feed2","ah")[0]==201,"publish ecosystem-specific advisories")
            scan1={"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.4.0-rc.2"},{"ecosystem":"heron","package":"libz","version":"2.0"}]}
            scan2={"day":1,"packages":[{"ecosystem":"wren","package":"libz","version":"1.4.0-rc.2"}]}
            dview=request(base,"/deployments/d1/scans","POST",scan1,"scan2","sc1")
            check(dview[0]==200 and [p["ecosystem"] for p in dview[1]["deployment"]["packages"]]==["heron","wren"],"scan distinguishes and orders same-name ecosystems")
            check(request(base,"/deployments/d2/scans","POST",scan2,"scan2","sc2")[0]==200,"second deployment scan")
            exw=request(base,"/exposures?ecosystem=wren",token="ops2"); exh=request(base,"/exposures?ecosystem=heron",token="ops2")
            check(len(exw[1]["exposures"])==2 and all(e["ecosystem"]=="wren" for e in exw[1]["exposures"]),"exposure ecosystem filter")
            check(len(exh[1]["exposures"])==1 and exh[1]["exposures"][0]["ecosystem"]=="heron","Heron exposure identity")
            grouped=request(base,"/plans","POST",{"day":3,"slots":1},"ops2","gp")
            check(grouped[0]==201 and len(grouped[1]["plan"]["upgrades"])==2 and all(u["ecosystem"]=="wren" and u["version"]=="1.4.0" for u in grouped[1]["plan"]["upgrades"]),"one Wren package-version slot upgrades two deployments")
            yank_body={"ecosystem":"wren","package":"libz","version":"1.4.0+anything","day":3}
            yank=request(base,"/yanks","POST",yank_body,"feed2","yk")
            check(yank[0]==200 and yank[1]["yank"]["version"]=="1.4.0" and request(base,"/yanks","POST",yank_body,"feed2","yk")==yank,"yank uses released spelling and is idempotent")
            freeze_body={"deployment_id":"d2","from":4,"until":4,"day":3}
            freeze=request(base,"/freezes","POST",freeze_body,"team2","fr")
            check(freeze[0]==201 and freeze[1]["freeze"]==freeze_body and request(base,"/freezes","POST",freeze_body,"team2","fr")==freeze,"team freeze is recorded and idempotent")
            next_plan=request(base,"/plans","POST",{"day":4,"slots":2},"ops2","np")
            ups=next_plan[1]["plan"]["upgrades"]
            check(next_plan[0]==201 and all(u["deployment_id"]!="d2" for u in ups) and all(u["version"]!="1.4.0" for u in ups) and any(u["version"]=="1.4.1" for u in ups),"plan skips frozen deployment and yanked release")
            check(request(base,"/yanks","POST",{"ecosystem":"wren","package":"libz","version":"1.4.0","day":4},"feed2","yk2")[0]==409,"semantic duplicate yank refused")
            proc.kill(); proc.wait(timeout=2)
            proc=subprocess.Popen([sys.executable,os.path.join(ROOT,"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            for _ in range(100):
                try:
                    if request(base,"/health")[0]==200: break
                except OSError: time.sleep(.03)
            check(request(base,"/plans","POST",{"day":3,"slots":1},"ops2","gp")==grouped,"ecosystem plan and its response survive restart")
            check(request(base,"/freezes","POST",freeze_body,"team2","fr")==freeze and request(base,"/yanks","POST",{"ecosystem":"wren","package":"libz","version":"1.4.0","day":4},"feed2","yk2")[0]==409,"freeze and refused yank retries survive restart")
            check(request(base,"/summary",token="ops2")[1]["day"]==4 and len(request(base,"/exposures?ecosystem=wren",token="ops2")[1]["exposures"])==2,"ecosystem exposures and day survive restart")

            # Stage 1 export imports into Stage 2 without changing a cached response body.
            p1=free_port(); legacy_dir=tempfile.mkdtemp(); legacy_env=dict(os.environ,PORT=str(p1),DATA_FILE=os.path.join(legacy_dir,"state.json"))
            legacy=subprocess.Popen([sys.executable,os.path.join(ROOT,"..","stage-1","server.py")],env=legacy_env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            legacy_base="http://127.0.0.1:%d"%p1
            try:
                for _ in range(100):
                    try:
                        if request(legacy_base,"/health")[0]==200: break
                    except OSError: time.sleep(.03)
                legacy_reset={"teams":[{"team_id":"oldteam","token":"old-team"}],"deployments":[{"deployment_id":"oldd","team_id":"oldteam","criticality":4,"windows":[0]}],"feed_token":"old-feed","scanner_token":"old-scan","ops_token":"old-ops"}
                check(request(legacy_base,"/_test/reset","POST",legacy_reset)[0]==204,"start Stage 1 migration fixture")
                legacy_release=request(legacy_base,"/releases","POST",{"package":"legacy","version":"1.0.0","day":0},"old-feed","legacy-key")
                request(legacy_base,"/deployments/oldd/scans","POST",{"day":1,"packages":[{"package":"legacy","version":"1.0.0"}]},"old-scan","legacy-scan")
                legacy_export=request(legacy_base,"/_test/export")
                check(legacy_release[0]==201 and request(base,"/_test/import","POST",legacy_export[1])[0]==204,"Stage 1 export imports")
                check(request(base,"/releases","POST",{"package":"legacy","version":"1.0.0","day":0},"old-feed","legacy-key")==legacy_release,"Stage 1 cached response replays exactly after import")
                migrated=request(base,"/deployments/oldd",token="old-team")
                check(migrated[0]==200 and migrated[1]["deployment"]["packages"]==[{"ecosystem":"plain","package":"legacy","version":"1.0.0"}],"Stage 1 inventory migrates as plain ecosystem")
            finally:
                legacy.terminate()
                try: legacy.wait(timeout=3)
                except subprocess.TimeoutExpired: legacy.kill(); legacy.wait()
                import shutil; shutil.rmtree(legacy_dir)
            print("HTTP smoke suite passed")
        finally:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()


if __name__ == "__main__":
    main()

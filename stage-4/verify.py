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
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.abspath(__file__))


def request(base, path, method="GET", data=None, token=None, key=None, timeout=2):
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
        with urllib.request.urlopen(req, timeout=timeout) as r:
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

            # Stage 3 dependencies affect exposure provenance and whether upgrade sets are allowed.
            reset3={"teams":[{"team_id":"t3","token":"team3"}],"deployments":[
                {"deployment_id":"d1","team_id":"t3","criticality":5,"windows":[3,4]},
                {"deployment_id":"d2","team_id":"t3","criticality":4,"windows":[3,4]}],
                "feed_token":"feed3","scanner_token":"scan3","ops_token":"ops3"}
            check(request(base,"/_test/reset","POST",reset3)[0]==204,"Stage 3 reset")
            def rel3(pkg,ver,key,requires=None):
                body={"package":pkg,"version":ver,"day":0}
                if requires is not None: body["requires"]=requires
                return request(base,"/releases","POST",body,"feed3",key)
            req_old=[{"package":"libz","range":{"introduced":None,"fixed":"1.1.0"}}]
            req_new=[{"package":"libz","range":{"introduced":"1.1.0","fixed":None}}]
            req_mid=[{"package":"libz","range":{"introduced":"1.1.0","fixed":"2.0.0"}}]
            check(rel3("libz","1.0.0","l0")[0]==201 and rel3("libz","1.1.0","l1")[0]==201 and rel3("libz","2.0.0","l2")[0]==201,"publish vulnerable and fixed dependency versions")
            check(rel3("libz","1.0.5","l05")[0]==201,"publish later vulnerable dependency version")
            check(request(base,"/releases","POST",{"package":"self","version":"1.0.0","day":0,"requires":[{"package":"self","range":{"introduced":None,"fixed":None}}]},"feed3","bad-self")[0]==422,"reject self dependency")
            dupreq=[{"package":"missing","range":{"introduced":None,"fixed":None}}]*2
            check(request(base,"/releases","POST",{"package":"dupe","version":"1.0.0","day":0,"requires":dupreq},"feed3","bad-duplicate")[0]==422,"reject duplicate dependency target")
            ar1=rel3("api","1.0.0","a0",req_old); ar2=rel3("api","2.0.0","a2",req_new)
            wr1=rel3("worker","1.0.0","w0",req_old); wr2=rel3("worker","2.0.0","w2",req_mid)
            check(ar1[0]==201 and ar1[1]["release"]["requires"]==req_old and ar2[0]==201 and wr1[0]==201 and wr2[0]==201,"release records include validated requirements")
            adv3={"advisory_id":"DEP1","package":"libz","ranges":[{"introduced":None,"fixed":"1.1.0"}],"severity":90,"likelihood":100,"day":1}
            check(request(base,"/advisories","POST",adv3,"feed3","depadv")[0]==201,"publish dependency advisory")
            pkgset=[{"package":"libz","version":"1.0.0"},{"package":"api","version":"1.0.0"},{"package":"worker","version":"1.0.0"}]
            check(request(base,"/deployments/d1/scans","POST",{"day":2,"packages":pkgset},"scan3","ds1")[0]==200 and request(base,"/deployments/d2/scans","POST",{"day":2,"packages":pkgset},"scan3","ds2")[0]==200,"scan dependency graph")
            via=request(base,"/exposures",token="ops3")[1]["exposures"]
            check(len(via)==2 and via[0]["via"]==["api","worker"],"exposure via lists top-level dependency parents")
            plan2=request(base,"/plans","POST",{"day":3,"slots":2},"ops3","dep-plan-2")
            changed_inventory=[{"package":"libz","version":"1.0.5"},{"package":"api","version":"1.0.0"},{"package":"worker","version":"1.0.0"}]
            check(request(base,"/deployments/d1/scans","POST",{"day":3,"packages":changed_inventory},"scan3","ds1-later")[0]==200,"record later vulnerable scan")
            plan3=request(base,"/plans","POST",{"day":4,"slots":3},"ops3","dep-plan-3")
            check(plan2[0]==201 and len(plan2[1]["plan"]["upgrades"])==0,"insufficient slots cannot break installed requirements")
            ups=plan3[1]["plan"]["upgrades"]
            check(plan3[0]==201 and {u["package"] for u in ups}=={"api","worker","libz"} and len(ups)==3,"minimum dependency-safe bundle closes exposure")
            # Historical reads reconstruct inventory, exposures, exploit flags and settings as of a day.
            dview=request(base,"/deployments/d1?as_of=1",token="ops3")[1]["deployment"]
            check(dview["last_scan_day"] is None and dview["packages"]==[],"historical deployment predates first scan")
            oldex=request(base,"/exposures?as_of=2",token="ops3")[1]["exposures"]
            check(len(oldex)==2 and oldex[0]["version"]=="1.0.0" and oldex[0]["via"]==["api","worker"] and not oldex[0]["exploited"],"historical exposure preserves old version and provenance")
            laterex=request(base,"/exposures?as_of=3",token="ops3")[1]["exposures"]
            check(laterex[0]["version"]=="1.0.5" and request(base,"/deployments/d1?as_of=3",token="ops3")[1]["deployment"]["last_scan_day"]==3,"historical reads select the latest scan by day")
            check(request(base,"/summary?as_of=2",token="ops3")[1]["day"]==2,"historical summary uses requested day")
            check(request(base,"/advisories/DEP1/exploited","POST",{"day":5},"feed3","dep-exploit")[0]==200,"flag advisory exploited later")
            check(request(base,"/deployments/d1/changes","POST",{"day":6,"criticality":2},"ops3","dep-change")[0]==200,"change deployment criticality later")
            check(request(base,"/summary?as_of=4",token="ops3")[1]["exploited_open"]==0 and request(base,"/summary?as_of=5",token="ops3")[1]["exploited_open"]==2,"historical summary applies exploit day")
            check(request(base,"/deployments/d1?as_of=5",token="ops3")[1]["deployment"]["criticality"]==5 and request(base,"/deployments/d1?as_of=6",token="ops3")[1]["deployment"]["criticality"]==2,"historical deployment settings follow change day")
            invalid_asof=request(base,"/exposures?limit=0&as_of=999",token="ops3")
            check(invalid_asof[0]==422 and invalid_asof[1]["error"]["message"]=="Invalid limit","exposure limit validation precedes as_of")
            check(request(base,"/summary?as_of=999",token="ops3")[0]==422,"reject as_of above highest accepted day")

            # A reachable dependency cycle still has its top-level entry point; an isolated cycle has no via root.
            reset_cycle={"teams":[{"team_id":"cyc","token":"cycle-team"}],"deployments":[{"deployment_id":"dc","team_id":"cyc","criticality":2,"windows":[0]}],"feed_token":"cycle-feed","scanner_token":"cycle-scan","ops_token":"cycle-ops"}
            check(request(base,"/_test/reset","POST",reset_cycle)[0]==204,"reset dependency-cycle fixture")
            def cycle_release(pkg,requires,key):
                return request(base,"/releases","POST",{"package":pkg,"version":"1.0.0","day":0,"requires":requires},"cycle-feed",key)
            def need(pkg): return [{"package":pkg,"range":{"introduced":None,"fixed":None}}]
            cycle_ok=(cycle_release("root",need("a"),"cr")[0]==201 and cycle_release("a",need("b"),"ca")[0]==201 and
                cycle_release("b",need("a"),"cb")[0]==201 and cycle_release("x",need("y"),"cx")[0]==201 and cycle_release("y",need("x"),"cy")[0]==201)
            check(cycle_ok,"publish reachable and isolated dependency cycles")
            for aid,pkg in (("CA","a"),("CX","x")):
                check(request(base,"/advisories","POST",{"advisory_id":aid,"package":pkg,"ranges":[{"introduced":None,"fixed":None}],"severity":50,"likelihood":1,"day":0},"cycle-feed","adv-"+aid)[0]==201,"publish cycle exposure "+pkg)
            cycle_packages=[{"package":p,"version":"1.0.0"} for p in ("root","a","b","x","y")]
            check(request(base,"/deployments/dc/scans","POST",{"day":0,"packages":cycle_packages},"cycle-scan","cycle-scan-key")[0]==200,"scan cyclic dependency graph")
            via_cycle=request(base,"/exposures",token="cycle-ops")[1]["exposures"]
            check([(e["package"],e["via"]) for e in via_cycle]==[("a",["root"]),("x",[])],"dependency cycles preserve reachable roots and empty isolated-cycle via")
            proc.terminate(); proc.wait(timeout=3)
            proc=subprocess.Popen([sys.executable,os.path.join(ROOT,"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            for _ in range(100):
                try:
                    if request(base,"/health")[0]==200: break
                except OSError: time.sleep(.03)
            persisted=request(base,"/exposures",token="cycle-ops")[1]["exposures"]
            check([(e["package"],e["via"]) for e in persisted]==[("a",["root"]),("x",[])],"dependency requires and exposure provenance survive restart")

            # Stage 2 documents import with exact replay, and historical reads cannot precede import day.
            p2=free_port(); stage2_dir=tempfile.mkdtemp(); stage2_env=dict(os.environ,PORT=str(p2),DATA_FILE=os.path.join(stage2_dir,"state.json"))
            stage2=subprocess.Popen([sys.executable,os.path.join(ROOT,"..","stage-2","server.py")],env=stage2_env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            stage2_base="http://127.0.0.1:%d"%p2
            try:
                for _ in range(100):
                    try:
                        if request(stage2_base,"/health")[0]==200: break
                    except OSError: time.sleep(.03)
                reset_s2={"teams":[{"team_id":"old2","token":"team-old2"}],"deployments":[{"deployment_id":"d-old2","team_id":"old2","criticality":3,"windows":[0]}],"feed_token":"feed-old2","scanner_token":"scan-old2","ops_token":"ops-old2"}
                check(request(stage2_base,"/_test/reset","POST",reset_s2)[0]==204,"start Stage 2 import fixture")
                cached=request(stage2_base,"/releases","POST",{"ecosystem":"wren","package":"legacy2","version":"1.0.0","day":0},"feed-old2","legacy2-key")
                check(request(stage2_base,"/deployments/d-old2/scans","POST",{"day":2,"packages":[{"ecosystem":"wren","package":"legacy2","version":"1.0.0"}]},"scan-old2","legacy2-scan")[0]==200,"record Stage 2 import inventory")
                stage2_export=request(stage2_base,"/_test/export")
                imported=request(base,"/_test/import","POST",stage2_export[1])
                check(imported[0]==204 and request(base,"/releases","POST",{"ecosystem":"wren","package":"legacy2","version":"1.0.0","day":0},"feed-old2","legacy2-key")==cached,"Stage 2 import preserves ecosystem and exact cached response")
                floor=stage2_export[1]["state"]["highest_day"]
                check(request(base,"/summary?as_of=%d"%(floor-1),token="ops-old2")[0]==422 and request(base,"/summary?as_of=%d"%floor,token="ops-old2")[0]==200,"Stage 2 import enforces historical floor")
                hist_dep=request(base,"/deployments/d-old2?as_of=%d"%floor,token="team-old2")[1]["deployment"]
                check(hist_dep["packages"]==[{"ecosystem":"wren","package":"legacy2","version":"1.0.0"}],"Stage 2 import seeds historical inventory with ecosystem")
            finally:
                stage2.terminate()
                try: stage2.wait(timeout=3)
                except subprocess.TimeoutExpired: stage2.kill(); stage2.wait()
                import shutil; shutil.rmtree(stage2_dir)
            # Stage 4 retroactive advisory/scan events distinguish event time from knowledge time.
            reset4={"teams":[{"team_id":"t4","token":"team4"}],"deployments":[{"deployment_id":"d4","team_id":"t4","criticality":4,"windows":[2]}],"feed_token":"feed4","scanner_token":"scan4","ops_token":"ops4"}
            check(request(base,"/_test/reset","POST",reset4)[0]==204,"Stage 4 reset")
            check(request(base,"/releases","POST",{"package":"libz","version":"1.0.0","day":0},"feed4","s4r0")[0]==201 and request(base,"/releases","POST",{"package":"libz","version":"1.2.0","day":0},"feed4","s4r1")[0]==201,"publish Stage 4 releases")
            check(request(base,"/advisories","POST",{"advisory_id":"A4","package":"libz","ranges":[{"introduced":None,"fixed":"1.2.0"}],"severity":75,"likelihood":1,"day":1},"feed4","s4a")[0]==201,"publish Stage 4 advisory")
            check(request(base,"/deployments/d4/scans","POST",{"day":2,"packages":[{"package":"libz","version":"1.0.0"}]},"scan4","s4scan2")[0]==200,"open Stage 4 exposure")
            check(request(base,"/advisories/A4/amendments","POST",{"day":4,"severity":95},"feed4","s4am")[0]==200,"amend severity and retain range")
            old_fix=request(base,"/exposures?as_of=3",token="ops4")[1]["exposures"][0]["fix_by"]
            new_fix=request(base,"/exposures?as_of=4",token="ops4")[1]["exposures"][0]["fix_by"]
            check(old_fix==32 and new_fix==9,"historical severity amendment moves fix-by for an open exposure")
            close_change=request(base,"/advisories/A4/amendments","POST",{"day":5,"ranges":[{"introduced":None,"fixed":"1.0.0"}]},"feed4","s4close")
            reopen_change=request(base,"/advisories/A4/amendments","POST",{"day":6,"ranges":[{"introduced":None,"fixed":"1.2.0"}]},"feed4","s4reopen")
            reopened=request(base,"/exposures?as_of=6",token="ops4")[1]["exposures"]
            check(close_change[0]==200 and request(base,"/exposures?as_of=5",token="ops4")[1]["exposures"]==[] and reopen_change[0]==200 and reopened[0]["opened_day"]==6,"range amendments close and reopen exposure with a fresh opened day")
            check(request(base,"/advisories/A4/exploited","POST",{"day":8,"since":4},"feed4","s4exploit")[1]["advisory"]["exploited_day"]==4,"late exploit records since day")
            check(request(base,"/summary?as_of=4&known=7",token="ops4")[1]["exploited_open"]==0 and request(base,"/summary?as_of=4&known=8",token="ops4")[1]["exploited_open"]==1,"known cutoff follows accepted request day and sequence")
            acceptance=request(base,"/acceptances","POST",{"deployment_id":"d4","advisory_id":"A4","until":12,"day":9},"team4","s4accept")
            accepted_row=request(base,"/exposures",token="ops4")[1]["exposures"][0]
            check(acceptance[0]==201 and accepted_row["accepted_until"]==12 and not accepted_row["overdue"] and request(base,"/summary",token="ops4")[1]["risk"]==0,"accepted exposure reports accepted_until and contributes zero risk")
            plan_accepted=request(base,"/plans","POST",{"day":9,"slots":1},"ops4","s4plan")
            check(plan_accepted[0]==201 and plan_accepted[1]["plan"]["upgrades"]==[],"accepted exposure is left off the plan")
            late=request(base,"/deployments/d4/scans","POST",{"day":3,"packages":[]},"scan4","s4late")
            known8=request(base,"/exposures?as_of=4&known=8",token="ops4")[1]["exposures"]
            known9=request(base,"/exposures?as_of=4&known=9",token="ops4")[1]["exposures"]
            check(late[0]==200 and len(known8)==1 and len(known9)==0,"late scan changes event-time history only after its knowledge point")
            check(request(base,"/exposures?known=9",token="ops4")[0]==422 and request(base,"/summary?as_of=4&known=3",token="ops4")[0]==422,"known requires valid as_of and cannot precede it")
            check(request(base,"/advisories/A4/withdrawal","POST",{"day":10},"feed4","s4withdraw")[0]==200 and request(base,"/summary",token="ops4")[1]["open_exposures"]==0,"withdrawal closes open exposure")
            check(request(base,"/advisories/A4/amendments","POST",{"day":11,"severity":40},"feed4","s4afterwithdraw")[0]==409 and request(base,"/advisories/A4/exploited","POST",{"day":11},"feed4","s4afterwithdraw2")[1]["error"]["code"]=="withdrawn","withdrawn advisory rejects amendment and exploit flag")
            check(request(base,"/releases","POST",{"package":"later","version":"1.0.0","day":25},"feed4","s4later")[0]==201,"advance highest day for stale late-scan check")
            too_old=request(base,"/deployments/d4/scans","POST",{"day":0,"packages":[]},"scan4","s4too-old")
            check(too_old[0]==409,"late scan beyond fourteen-day window is stale")
            proc.terminate(); proc.wait(timeout=3)
            proc=subprocess.Popen([sys.executable,os.path.join(ROOT,"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            for _ in range(100):
                try:
                    if request(base,"/health")[0]==200: break
                except OSError: time.sleep(.03)
            check(request(base,"/deployments/d4/scans","POST",{"day":0,"packages":[]},"scan4","s4too-old")==too_old and request(base,"/summary",token="ops4")[1]["day"]==25,"Stage 4 refusal replay and day survive hard process restart")

            # Stage 3 export migration keeps current state and history floor.
            p3=free_port(); stage3_dir=tempfile.mkdtemp(); stage3_env=dict(os.environ,PORT=str(p3),DATA_FILE=os.path.join(stage3_dir,"state.json"))
            stage3=subprocess.Popen([sys.executable,os.path.join(ROOT,"..","stage-3","server.py")],env=stage3_env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            stage3_base="http://127.0.0.1:%d"%p3
            try:
                for _ in range(100):
                    try:
                        if request(stage3_base,"/health")[0]==200: break
                    except OSError: time.sleep(.03)
                reset_s3={"teams":[{"team_id":"old3","token":"team-old3"}],"deployments":[{"deployment_id":"d-old3","team_id":"old3","criticality":3,"windows":[0]}],"feed_token":"feed-old3","scanner_token":"scan-old3","ops_token":"ops-old3"}
                request(stage3_base,"/_test/reset","POST",reset_s3)
                cached3=request(stage3_base,"/releases","POST",{"ecosystem":"heron","package":"legacy3","version":"1.0","day":0},"feed-old3","legacy3-key")
                request(stage3_base,"/deployments/d-old3/scans","POST",{"day":5,"packages":[{"ecosystem":"heron","package":"legacy3","version":"1.0"}]},"scan-old3","legacy3-scan")
                export3=request(stage3_base,"/_test/export")
                imported3=request(base,"/_test/import","POST",export3[1])
                floor3=export3[1]["state"]["highest_day"]
                replay3=request(base,"/releases","POST",{"ecosystem":"heron","package":"legacy3","version":"1.0","day":0},"feed-old3","legacy3-key")
                check(imported3[0]==204 and replay3==cached3,"Stage 3 import preserves ecosystem and cached response replay")
                check(request(base,"/deployments/d-old3?as_of=%d"%(floor3-1),token="team-old3")[0]==422 and request(base,"/deployments/d-old3/scans","POST",{"day":floor3-1,"packages":[]},"scan-old3","legacy3-oldscan")[0]==409,"Stage 3 import enforces historical and scan floors")
                check(request(base,"/deployments/d-old3?as_of=%d"%floor3,token="team-old3")[1]["deployment"]["packages"]==[{"ecosystem":"heron","package":"legacy3","version":"1.0"}],"Stage 3 import retains ecosystem inventory at floor")
            finally:
                stage3.terminate()
                try: stage3.wait(timeout=3)
                except subprocess.TimeoutExpired: stage3.kill(); stage3.wait()
                import shutil; shutil.rmtree(stage3_dir)

            # Stage 4 state growth must still handle the service's 50-request in-flight limit.
            def concurrent_release(i):
                begin=time.monotonic()
                result=request(base,"/releases","POST",{"ecosystem":"crane","package":"load%d"%i,"version":"1.0","day":floor3},"feed-old3","load-%d"%i,timeout=1)
                return result[0],time.monotonic()-begin
            batch=time.monotonic()
            with ThreadPoolExecutor(max_workers=50) as pool:
                concurrent=list(pool.map(concurrent_release,range(50)))
            elapsed=time.monotonic()-batch
            check(all(status==201 and duration<1 for status,duration in concurrent) and elapsed<1,
                "50 concurrent Stage 3 releases finish within one second (batch %.3fs, max %.3fs)"%(elapsed,max(duration for _,duration in concurrent)))
            proc.terminate(); proc.wait(timeout=3)
            proc=subprocess.Popen([sys.executable,os.path.join(ROOT,"server.py")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.STDOUT)
            for _ in range(100):
                try:
                    if request(base,"/health")[0]==200: break
                except OSError: time.sleep(.03)
            after_load=request(base,"/_test/export")[1]["state"]["releases"]
            check(sum(1 for r in after_load if r["package"].startswith("load"))==50,"all concurrent Stage 3 releases persist across restart")
            print("HTTP smoke suite passed")
        finally:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill(); proc.wait()


if __name__ == "__main__":
    main()

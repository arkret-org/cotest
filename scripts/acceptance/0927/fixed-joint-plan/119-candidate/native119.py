"""Freeze and verify candidate 119 stages against the original registered commands."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "110-candidate"))
import formal110 as formal
from formal110 import c
import coland_full as cf
import independent
from family import CONFIG
from run import dependencies

SEQ = {"cotest-clippy":"119-1", "coland-clippy":"119-2", "coland-full":"119-7", "coland-media":"119-8"}
ORIGINAL = c.PLAN / "final-family-1710-integrated/proposals"

def registry():
    c.need(c.sha(formal.REGISTRY) == formal.REGISTRY_SHA, "registered commands changed")
    commands = {s:c.read(formal.REGISTRY)[i] for s,i in SEQ.items()}
    review = c.read(cf.REVIEW)
    full = commands["coland-full"]
    selectors = [row["selector"] for row in review["exclusions"]]
    c.need(len(set(selectors)) == len(selectors) == review["excluded_count"] == full["excluded_count"] == 20 and
           full["cargo"] == ["cargo","test","--workspace","--locked","--no-fail-fast","-j1","--","--exact",
                              *(x for s in selectors for x in ("--skip",s)), "--test-threads=1"], "Coland filter differs")
    c.need(commands["coland-media"]["native"][1:] == [cf.MEDIA,"--exact","--ignored","--nocapture","--test-threads=1"],
           "media selection changed")
    for s in ("cotest-clippy","coland-clippy"):
        c.need(commands[s]["cargo"] == ["cargo","clippy","--workspace","--all-targets","--locked","--keep-going","-j1","--","-D","warnings"], "strict flags changed")
    return commands

def basis():
    files = [Path(__file__),Path(cf.__file__),Path(formal.__file__),Path(c.__file__),Path(independent.__file__),
             Path(c.full_suite.__file__),formal.REGISTRY,cf.REVIEW,CONFIG,c.FIRST]
    return {str(p):c.sha(p) for p in files}

def inputs(plan):
    root,pin = formal.validate_plan(plan)
    c.need(len(pin["pins"]) == 13 and pin["pins"] == dict(c.baseline.sources(),coland=pin["pins"]["coland"],cotest=pin["pins"]["cotest"]),
           "expected exactly two revised repositories")
    for name,revision in pin["pins"].items():
        c.need(Path(pin["paths"][name]) == (root/name).resolve() and c.gate.revision(root/name) == revision, "changed source "+name)
    return root,pin

def donor(plan,product):
    root,pin = inputs(plan)
    seal = c.read(product/"seal.json")
    runtime = c.read(product/"runtime-inputs.json")
    station = c.read(product/"station.json")
    c.need(seal == dict(plan_sha256=c.sha(plan/"plan.json"),freeze_sha256=c.sha(plan/"freeze.json"),
                        station_sha256=c.sha(product/"station.json"),runtime_sha256=c.sha(product/"runtime-inputs.json")),
           "candidate service seal does not match the final 110 plan")
    c.need(station["all_sources"] == pin["pins"] and station["messages_sha256"] == c.sha(product/"coland-build.jsonl")
          and set(station["products"]) == {"coland","coland-keystore-snapshot"}, "candidate build origin mismatch")
    for name,row in station["products"].items():
        c.need(row == runtime["candidate_station"][name] and row["git"] == pin["pins"]["coland"] and
               c.sha(row["path"]) == row["sha256"] and Path(row["src"]).is_relative_to(root/"coland"),
               "candidate product mismatch "+name)
    for key,value in c.original_products().items():
        if key == "browser":
            for role,row in value.items():
                c.need(all(runtime[key][role][field] == row[field] for field in ("export","sha256","runtime_source_sha256","build_stamp_sha256")), "browser mismatch")
        else:
            c.need(runtime[key] == value, "original product changed "+key)
    env = {key:value["path"] for key,value in runtime["services"].items()}
    env.update({key:value["path"] for key,value in runtime["savfox"].items()})
    env.update({key:str(value["export"]) for key,value in runtime["browser"].items()})
    env.update(COTEST_NATIVE_APPLET_HOST_PRODUCT=runtime["applet"]["manifest"], COTEST_SDK_ARTIFACT_MANIFEST=runtime["sdk"]["path"],
               COLAND_BIN=station["products"]["coland"]["path"], COLAND_KEYSTORE_SNAPSHOT_BIN=station["products"]["coland-keystore-snapshot"]["path"])
    return env

def label(stage):
    return SEQ[stage]+"-final-1710-integrated-"+stage

def frozen(plan,product):
    root,pin = inputs(plan)
    return dict(plan=str(plan),plan_sha256=c.sha(plan/"plan.json"),root=str(root),pins=pin["pins"],paths=pin["paths"],
                products=str(product),seal_sha256=c.sha(product/"seal.json"),programs=donor(plan,product),
                registry=registry(),binding=basis(),old_specs={s:c.sha(ORIGINAL/(label(s)+".json")) for s in SEQ},
                runner_sha256=c.sha(root/"cotest/scripts/run-native-rust-tests.py"))

def folder_for(plan):
    return HERE/plan.name

def load(folder):
    data = c.read(folder/"freeze.json")
    c.need(folder == folder_for(Path(data["plan"])) and data == frozen(Path(data["plan"]),Path(data["products"])), "119 source or service seal changed")
    return data

def proposal(folder,data,stage):
    old=c.read(ORIGINAL/(label(stage)+".json"))
    return dict(old,repo=data["paths"][data["registry"][stage]["repo"]],sources=list(data["paths"].values()),
                args=[old["args"][0],"-B",str(Path(__file__).resolve()),"execute",str(folder),stage])

def prepare(plan,product):
    data=frozen(plan,product);folder=folder_for(plan);folder.mkdir(exist_ok=True)
    path=folder/"freeze.json"
    if path.exists(): c.need(c.read(path)==data,"refusing to replace a frozen 119 plan")
    else: c.save(path,data)
    for stage in SEQ:
        path=folder/(label(stage)+".proposal")
        value=proposal(folder,data,stage)
        if path.exists(): c.need(c.read(path)==value,"previous proposal differs")
        else: c.save(path,value)
    return folder

def activate(folder):
    data=load(folder)
    queue=c.STAGE/"current-queue"
    plan=Path(data["plan"])
    suffix=plan.name.removeprefix("formal-")
    owners=[
        ("111-formal-full-"+suffix,plan/"queue-entry.json"),
        ("110-0aa-formal-products-"+suffix,plan/("110-0aa-formal-products-"+suffix+".proposal")),
    ]
    matches=[queue/(name+".running") for name,entry in owners
             if (queue/(name+".running")).is_file() and entry.is_file()
             and c.read(queue/(name+".running"))==c.read(entry)]
    c.need(len(matches)==1,"candidate workspace or product job must own the serial slot")
    running=matches[0]
    for stage in SEQ:
        queued=queue/(label(stage)+".json")
        original=ORIGINAL/queued.name
        proposal_file=folder/(label(stage)+".proposal")
        expected=proposal(folder,data,stage)
        c.need(c.read(proposal_file)==expected and c.sha(original)==data["old_specs"][stage],"proposal mismatch")
        if queued.is_file() and c.read(queued)==expected:
            continue
        archive=folder/(queued.name+".original")
        if not archive.exists():
            c.need(queued.is_file() and c.sha(queued)==c.sha(original),"unrecognized pending job")
            os.link(queued,archive)
        c.need(c.sha(archive)==c.sha(original) and queued.is_file() and c.sha(queued)==c.sha(original),
               "original queue receipt changed")
        pending=folder/(queued.name+".new")
        if not pending.exists(): os.link(proposal_file,pending)
        c.need(c.read(pending)==expected and running.is_file(),"serial ownership changed")
        os.replace(pending,queued)

def area_for(folder):
    return c.OUT/("native119-"+folder.name)

def execute(folder,stage):
    data=load(folder);root=Path(data["root"])
    c.need(stage in SEQ,"unregistered stage")
    entry=proposal(folder,data,stage)
    c.need(c.read(c.STAGE/"current-queue"/(entry["label"]+".running"))==entry,"serial ownership missing")
    area=area_for(folder);area.mkdir(exist_ok=True)
    attempt=Path(tempfile.mkdtemp(prefix=stage+"-",dir=area));print(attempt,flush=True)
    runner=root/"cotest/scripts/run-native-rust-tests.py"
    c.station_channel.ROOT=root
    env=c.station_channel.environment();env.update(data["programs"])
    rtc=c.STAGE/"linux-media";exports=dict(line.split("=",1) for line in (rtc/"exports").read_text().splitlines())
    env.update(COTEST_SUT_MODE="process", COTEST_SUT_MANIFEST=str(root/"coland/Cargo.toml"), CARGO_TERM_COLOR="never",
               COLAND_TEST_SFU_PYTHON=str(rtc/"probe.py"),COLAND_TEST_LIVEKIT_BIN=exports["COLAND_TEST_LIVEKIT_BIN"],
               COTEST_ARTIFACT_DIR=str(attempt),COTEST_SERVICE_LOG_DIR=str(attempt/"services"))
    (attempt/"services").mkdir(mode=0o700)
    selection=data["registry"][stage];cwd=root/selection["repo"]
    c.save(attempt/"inputs.json",dict(freeze=str(folder/"freeze.json"),freeze_sha256=c.sha(folder/"freeze.json"),
        stage=stage,cwd=str(cwd),sources=data["pins"],selection=selection,programs=data["programs"],rtc_exports_sha256=c.sha(rtc/"exports")))
    if stage in ("coland-full","coland-media"):
        if stage == "coland-media":
            full_attempt=Path(c.read(area/"coland-full-receipt.json")["libtest"]).parent
            admit("coland-full",full_attempt,checked("coland-full",full_attempt))
        cf.COLAND=cwd;cf.RUNNER=runner;cf.gate.revisions=lambda:c.heads(root)
        with c.full_suite.databases(root/"cotest",attempt,env) as pg:
            check=urlsplit(pg["DATABASE_URL"]);admin=urlsplit(pg["SUITE_ADMIN"])
            c.need(check.hostname==admin.hostname=="127.0.0.1" and check.port==admin.port and Path(pg["SUITE_PG_DATA"])==attempt/"pgdata","new PG missing")
            c.save(attempt/"postgres.json",dict(host=check.hostname,port=check.port,data=pg["SUITE_PG_DATA"]))
            actual={k:v for k,v in pg.items() if not k.startswith("SUITE_")}
            if stage == "coland-media":
                cf.run_media(area,attempt,actual,data["pins"])
                return
            c.full_suite.check_media(c.STAGE,attempt,actual)
            cf.run_full(area,attempt,actual,data["pins"])
        independent.OUT=area
        details=independent.integrated_coland_cases()
    else:
        argv=[sys.executable,str(runner),*selection["cargo"]]
        with (attempt/"command.log").open("xb") as f:
            run=subprocess.run(argv,cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT)
        details=dict(argv=argv,code=run.returncode)
        c.save(attempt/"strict.json",details)
        c.need(run.returncode==0,"strict check failed: "+str(attempt))
    c.need(c.heads(root)==data["pins"],"source drift")
    c.save(attempt/"result.json",dict(stage=stage,details=details,inputs_sha256=c.sha(attempt/"inputs.json"),log_sha256=c.sha(attempt/"command.log")))

def checked(stage,attempt):
    attempt=Path(attempt).resolve()
    payload=c.read(attempt/"inputs.json")
    folder=Path(payload["freeze"]).parent
    data=load(folder)
    area=area_for(folder);root=Path(data["root"])
    c.need(attempt.parent==area and attempt.name.startswith(stage+"-") and
           payload["freeze_sha256"]==c.sha(folder/"freeze.json") and payload["stage"]==stage and
           payload["cwd"]==str(root/data["registry"][stage]["repo"]) and
           payload["selection"]==data["registry"][stage] and payload["programs"]==data["programs"] and
           payload["rtc_exports_sha256"]==c.sha(c.STAGE/"linux-media/exports"),"119 runtime inputs differ")
    group=c.read(attempt/"result.json")
    c.need(group["stage"]==stage and group["inputs_sha256"]==c.sha(attempt/"inputs.json") and
           group["log_sha256"]==c.sha(attempt/"command.log"), "119 log changed")
    if stage.endswith("-clippy"):
        code=c.read(attempt/"strict.json")
        c.need(code==group["details"] and code["code"]==0 and code["argv"]==[
            sys.executable,str(root/"cotest/scripts/run-native-rust-tests.py"),*data["registry"][stage]["cargo"]],"strict invocation mismatch")
    else:
        proofs=c.read(attempt/"exit.json")
        cmd=c.read(attempt/"command.json")["argv"]
        c.need(stage=="coland-full" and cmd[1:4]==[str(root/"cotest/scripts/run-native-rust-tests.py"),"--libtest-report",str(attempt/"libtest.json")] and cmd[4:]==data["registry"][stage]["cargo"],"full argv differs")
        c.need(proofs==c.read(area/"coland-full-receipt.json") and proofs["success"] and proofs["source_unchanged"] and
               proofs["sources"]==data["pins"] and proofs["cargo_exit"]==0 and proofs["review_sha256"]==c.sha(cf.REVIEW) and
               proofs["explicit_exclusions"]==c.read(cf.REVIEW)["exclusions"] and proofs["native_filtered_out"]==20 and
               proofs["matched_reviewed_filter"] and proofs["doctests_completed"] and not proofs["default_missing_targets"] and
               proofs["libtest_counts"].get("failed",0)==0 and proofs["libtest_sha256"]==c.sha(attempt/"libtest.json") and
               proofs["log_sha256"]==group["log_sha256"] and proofs["http_bound"] and
               proofs["http_binary"]["snapshot"]==str(attempt/"http-libtest") and
               proofs["http_binary"]["sha256"]==c.sha(attempt/"http-libtest"),"full/retained libtest differs")
        independent.OUT=area
        c.need(independent.integrated_coland_cases()==group["details"],"integrated case coverage changed")
        pg=c.read(attempt/"postgres.json")
        c.need(pg["data"]==str(attempt/"pgdata") and pg["host"]=="127.0.0.1" and pg["port"]>0 and
               c.read(attempt/"rtc-runtime.log")==c.read(c.STAGE/"linux-media/tools-verified.json") and (attempt/"pg-stop.log").is_file(),"missing local runtime receipts")
    pending=c.STAGE/"current-queue"
    sealed=pending/(label(stage)+".done")
    entry=proposal(folder,data,stage)
    exit_path=c.STAGE/(label(stage)+"-exit.json")
    wrapper=c.read(exit_path)
    c.need(c.read(sealed)==entry and wrapper["exit_code"]==0 and wrapper["command"]==entry["args"] and
           wrapper["source_unchanged"] and wrapper["inputs_before"]==wrapper["inputs_after"] and
           {k:v["head"] for k,v in wrapper["inputs_before"].items()}==
           {v:data["pins"][k] for k,v in data["paths"].items()}, "wrong serial receipt")
    deps={}
    for name in dependencies(stage):
        previous=c.OUT/"final-steps"/(name+".json")
        row=c.read(previous)
        c.need(row["passed"] and row["config_sha256"]==c.sha(CONFIG),"unqualified prerequisite "+name)
        deps[name]=c.sha(previous)
    return dict(action=stage,passed=True,sources=data["pins"],effective_paths=data["paths"],dependencies=deps,
                config_sha256=c.sha(CONFIG),details=dict(native119=str(attempt),proofs={str(p):c.sha(p) for p in (
                    sealed,exit_path,attempt/"inputs.json",attempt/"result.json",folder/"freeze.json",Path(data["products"])/"seal.json")}))

def check_media_result(full_attempt,media):
    # Independently verify a receipt produced by the existing formal media runner.
    full=checked("coland-full",full_attempt)
    media=Path(media).resolve()
    full_attempt=Path(full_attempt).resolve()
    prev=c.read(full_attempt/"exit.json");m=c.read(media/"exit.json")
    c.need(media.parent==full_attempt.parent and m==c.read(media.parent/"coland-two-publishers-receipt.json") and
           m["success"] and m["source_unchanged"] and m["complete_exact_test"] and m["exit_code"]==0 and
           m["sources"]==full["sources"] and m["http_binary"]==prev["http_binary"] and
           m["owner_full_log_sha256"]==c.sha(full_attempt/"command.log") and m["test"]==cf.MEDIA and
           m["marker_present"] and m["required_marker"]==cf.MARKER and cf.MARKER in (media/"command.log").read_text() and
           m["log_sha256"]==c.sha(media/"command.log") and c.read(media/"rtc-runtime.log")==c.read(c.STAGE/"linux-media/tools-verified.json"),
           "media receipt is not bound to the successful full run")
    binary=m["executed_binary"]
    c.need(binary in (prev["http_binary"]["snapshot"],prev["http_binary"]["cargo_executable"]) and
           c.sha(prev["http_binary"]["snapshot"])==prev["http_binary"]["sha256"] and
           c.read(media/"command.json")["argv"][2:]==["--",binary,*registry()["coland-media"]["native"][1:]],"media libtest selection changed")
    folder=Path(c.read(full_attempt/"inputs.json")["freeze"]).parent
    data=load(folder)
    inp=c.read(media/"inputs.json")
    c.need(inp["sources"]==data["pins"] and inp["programs"]==data["programs"] and
           Path(inp["cwd"]).resolve()==Path(data["paths"]["coland"]) and
           c.read(media/"command.json")["argv"][1]==str(Path(data["root"])/"cotest/scripts/run-native-rust-tests.py"),
           "media source, runner or product mismatch")
    pg=c.read(media/"postgres.json")
    c.need(pg["data"]==str(media/"pgdata") and pg["host"]=="127.0.0.1" and pg["port"]>0 and (media/"pg-stop.log").is_file(),"media database receipt missing")
    ref=c.STAGE/"current-queue"/(label("coland-media")+".done")
    entry=c.read(ref);exit_path=c.STAGE/(label("coland-media")+"-exit.json");wrapper=c.read(exit_path)
    c.need(entry==proposal(folder,data,"coland-media") and entry["label"]==label("coland-media") and wrapper["exit_code"]==0 and wrapper["command"]==entry["args"] and
           wrapper["source_unchanged"] and wrapper["inputs_before"]==wrapper["inputs_after"] and
           {path:row["head"] for path,row in wrapper["inputs_before"].items()}==
           {v:data["pins"][k] for k,v in data["paths"].items()} and
           set(entry["sources"])==set(data["paths"].values()), "media wrapper did not seal the same repositories")
    full_stage=c.OUT/"final-steps/coland-full.json"
    c.need(c.read(full_stage)==full,"media parent is not the admitted full Coland")
    return dict(action="coland-media",passed=True,sources=data["pins"],effective_paths=data["paths"],
                dependencies={"coland-full":c.sha(full_stage)},config_sha256=c.sha(CONFIG),
                details=dict(native119_media=str(media),full_attempt=str(full_attempt),media_exit_sha256=c.sha(media/"exit.json"),
                             binary_sha256=prev["http_binary"]["sha256"],inputs_sha256=c.sha(media/"inputs.json"),
                             wrapper_sha256=c.sha(exit_path),queue_sha256=c.sha(ref)))

def admit(stage,attempt,result):
    slot=c.OUT/"final-steps"/(stage+".json")
    if slot.is_file():
        original=c.read(slot)
        if original==result:return
        archive=Path(attempt)/("prior-"+stage+".json")
        if not archive.exists():archive.write_bytes(slot.read_bytes())
        c.need(c.sha(archive)==c.sha(slot),"prior step was already changed")
    tmp=slot.with_suffix(".new")
    c.save(tmp,result);os.replace(tmp,slot)

def preview():
    root=c.STAGE/"regression-pending/110-unified-candidate"
    pins=c.heads(root);c.need(len(pins)==13 and pins==dict(c.baseline.sources(),coland=pins["coland"],cotest=pins["cotest"]),"unexpected preview dependency")
    return dict(status="unfrozen",observed_sources=pins,commands=registry(),evidence=basis(),
                original_queue={s:{"sha256":c.sha(ORIGINAL/(label(s)+".json")),
                                 "pending":(c.STAGE/"current-queue"/(label(s)+".json")).is_file()} for s in SEQ})

if __name__=="__main__":
    mode,*args=sys.argv[1:]
    if mode=="preview":print(json.dumps(preview(),indent=2))
    elif mode=="prepare":print(prepare(*[Path(a).resolve() for a in args]))
    elif mode=="activate":activate(Path(args[0]).resolve())
    elif mode=="execute":execute(Path(args[0]).resolve(),args[1])
    elif mode=="audit":print(json.dumps(checked(args[0],args[1]),indent=2))
    elif mode=="admit":admit(args[0],args[1],checked(args[0],args[1]))
    elif mode=="admit-media":admit("coland-media",args[1],check_media_result(*args))
    elif mode=="audit-media":print(json.dumps(check_media_result(*args),indent=2))
    else:raise SystemExit("expected preview, prepare, execute, audit, admit, audit-media, or admit-media")

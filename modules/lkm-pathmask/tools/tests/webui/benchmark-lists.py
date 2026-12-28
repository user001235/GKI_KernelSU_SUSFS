"""Optional UI benchmark. Requires Playwright and Chromium, no device or real KSU.
Pass one or more project roots. Each result lists milliseconds per six inputs,
new li/label elements, first-row identity after clearing, and final row count.
"""
import json
import os
from pathlib import Path
from statistics import median
import sys

from playwright.sync_api import sync_playwright

FIXTURE = """
   const data=Array.from({length:1000},(_,i)=>({packageName:'org.sample.pkg'+String(i).padStart(4,'0'),appLabel:'应用 '+i,uid:10100+i,isSystem:false}));
   const byName=new Map(data.map(x=>[x.packageName,x]));
   window.ksu=createKsuStub({window,conf:{'/data/adb/pathmask/rule_mode.conf':'deny'}}).ksu;
   window.ksu.listPackages=()=>JSON.stringify([...byName.keys()]);
   window.ksu.getPackagesInfo=s=>JSON.stringify(JSON.parse(s).map(k=>byName.get(k)));
   window.adds=0;
   let create=document.createElement.bind(document);
   document.createElement=(tag,...args)=>{if(tag==='li'||tag==='label')window.adds++;return create(tag,...args)};
"""
TRIAL = """async()=>{const q=s=>document.querySelector(s), n=s=>document.querySelectorAll(s).length;
    q('#dock-apps').click();await new Promise(r=>setTimeout(r,50));
    if(n('#directoryList button')!==1000)throw Error(q('#directoryStatus').textContent);
    const hidden=n('#batchTargetList li');
    function trial(input,rows){
      const first=q(rows);let start=performance.now();window.adds=0;
      for(const query of ['pkg0','pkg09','pkg099','pkg0999','pkg09','']){
       input.value=query;input.dispatchEvent(new Event('input',{bubbles:true}));
       if(query==='pkg0999'&&n(rows)!==1)throw Error(query);
      }
      return [Math.round((performance.now()-start)*10)/10,window.adds,first===q(rows),n(rows)];
    }
    const dir=trial(q('#directorySearch'),'#directoryList button');
    q('#openBatchPathsBtn').click();
    const batch=trial(q('#batchTargetSearch'),'#batchTargetList input');
    q('#batchSelectVisibleBtn').click();
    const checked=n('#batchTargetList input:checked');
    q('#batchBackBtn').click();
    q('#loadAppsBtn').click();await new Promise(r=>setTimeout(r,50));
    const allow=trial(q('#searchInput'),'#appList label');
    return {hidden,dir,batch,allow,checked}}"""


def run_once(browser, path):
    page = browser.new_page(viewport={"width": 412, "height": 890}, locale="zh-CN")
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    try:
        stub = (path / "tools/tests/webui/ksu-stub.mjs").read_text(encoding="utf-8")
        page.add_init_script("(()=>{" + stub.replace("export ", "") + FIXTURE + "})();")
        page.goto((path / "ksu-module/webroot/index.html").as_uri())
        page.wait_for_function("typeof busy!=='undefined' && !busy")
        data = page.evaluate(TRIAL)
        assert not errors, errors
        assert data["checked"] == 1000
        assert all(data[key][3] == 1000 for key in ("dir", "batch", "allow"))
        return data
    finally:
        page.close()


if __name__ == "__main__":
    paths = [Path(arg).resolve() for arg in sys.argv[1:]] or [Path(__file__).resolve().parents[3]]
    samples = {path: [] for path in paths}
    with sync_playwright() as pw:
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM_BIN"), headless=True)
        print(browser.version, flush=True)
        for trial in range(3):
            for path in (paths if trial % 2 == 0 else paths[::-1]):
                result = run_once(browser, path)
                samples[path].append(result)
                print(path.name, trial, json.dumps(result), flush=True)
        browser.close()
    for path, runs in samples.items():
        print(path.name, {key: median(row[key][0] for row in runs) for key in ("dir", "batch", "allow")})

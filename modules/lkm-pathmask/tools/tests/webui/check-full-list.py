"""Optional Chromium test. Run with Python Playwright and a local Chromium binary."""
import os
from pathlib import Path
from playwright.sync_api import sync_playwright

here = Path(__file__).resolve().parent
root = here.parents[2] / 'ksu-module' / 'webroot'
stub = (here / 'ksu-stub.mjs').read_text(encoding='utf-8').replace('export ', '')
with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=True, executable_path=os.environ.get("CHROMIUM") or None,
                                 args=['--disable-gpu', '--disable-dev-shm-usage'])
    page = browser.new_page(viewport={'width':412,'height':890})
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.route("**/*", lambda route: route.continue_() if route.request.url.startswith("file:") else route.abort())
    page.add_init_script('(() => {\n' + stub + """
        window.ksu = createKsuStub({window}).ksu;
        const names = Array.from({length:1500}, (_,i) => "org.example.pkg" + String(i).padStart(4, '0'));
        window.ksu.listPackages = () => JSON.stringify(names);
        window.ksu.getPackagesInfo = raw => JSON.stringify(JSON.parse(raw).map(packageName =>
            ({packageName,appLabel:packageName,uid:10000 + Number(packageName.slice(-4)),isSystem:false})));
    })();""")
    page.goto((root/'index.html').as_uri())
    page.wait_for_function("document.title === 'PathMask v2.9.6'", timeout=10000)
    for button, rows, search in [('loadAppsBtn','#appList .appRow','searchInput'),
                                  ('dock-apps','#directoryList .directoryRow','directorySearch'),
                                  ('openBatchPathsBtn','#batchTargetList li','batchTargetSearch')]:
        page.evaluate("id => document.getElementById(id).click()",button)
        page.wait_for_function("s => document.querySelectorAll(s).length === 1500",arg=rows,timeout=12000)
        for value, count in [('pkg1499',1),('',1500)]:
            page.evaluate("""([id,value]) => {const el=document.getElementById(id); el.value=value;
                el.dispatchEvent(new Event('input',{bubbles:true}));}""",[search,value])
            page.wait_for_function("([s,n]) => document.querySelectorAll(s).length === n",arg=[rows,count],timeout=5000)
        print("PASS", rows, "1500 -> 1 -> 1500")
        if button == "loadAppsBtn":
            # Count only accesses to inventory package fields during the click.
            # Undo the instrumentation before loading the other two screens.
            reads = page.evaluate("""() => {
                let count = 0;
                const previous = apps.map(app => Object.getOwnPropertyDescriptor(app, 'pkg'));
                try {
                    apps.forEach((app,i) => Object.defineProperty(app, 'pkg', {
                        configurable:true, get(){ count++; return previous[i].value; }
                    }));
                    const box = document.querySelector('#appList input');
                    box.click();
                    if (!box.checked || document.querySelectorAll('#appList .selected').length !== 1)
                        throw Error('Whitelist selection did not update');
                    return count;
                } finally {
                    apps.forEach((app,i) => Object.defineProperty(app, 'pkg', previous[i]));
                }
            }""")
            print("Whitelist package field reads for one click:", reads)
            assert reads < 10, "Whitelist click scanned the inventory"
    page.evaluate("document.querySelector('#batchSelectVisibleBtn').click()")
    assert page.locator('#batchTargetList input:checked').count() == 1500
    assert not errors, errors
    print("PASS 1500 selected, no page errors", browser.version)
    browser.close()

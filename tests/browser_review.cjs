// Optional Chrome smoke test. Pass a running local --web URL as the first argument.
const {chromium} = require("playwright-core");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");

const file = data => ({name:"report.json", mimeType:"application/json", buffer:Buffer.from(JSON.stringify(data))});
const finding = (id, severity, category, title) => ({id, severity, category, title, evidence:"<b>literal</b>"});
const a = finding("R1", "HIGH", "Cookies", "Missing cookie attribute");
const b = finding("R2", "LOW", "Cache", "Cache settings");
const c = finding("R3", "HIGH", "Content", "Missing policy");
const report = (target, value, findings) => ({scan:{target}, score:{value}, findings});
const before = [report("example.test",70,[a,b]), report("two.test",80,[]), report("old.test",71,[])];
const after = [report("two.test",90,[]), report("example.test",87,[b,c]), report("extra.test",72,[])];

async function run() {
  const browser = await chromium.launch({channel:process.env.ARGUS_BROWSER === "bundled" ? undefined : "chrome",headless:true});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    const origin = new URL(process.argv[2]).origin;
    page.on("pageerror", err => errors.push(err.message));
    page.on("request", req => {
      if (new URL(req.url()).origin !== origin || req.url().endsWith("/review")) errors.push(req.url());
    });
    await page.context().grantPermissions(["clipboard-read","clipboard-write"], {origin});
    await page.goto(origin);
    await page.click('[data-mode="saved"]');
    await page.setInputFiles("#first",file(before));
    await page.press("#open","Enter");
    await page.waitForSelector("#save:visible");
    assert.equal(await page.textContent("#count"),"2 of 2");
    await page.selectOption("#target","1");
    assert.match(await page.textContent("#summary"),/80\/100/);
    await page.click('[data-mode="compare"]');
    await page.setInputFiles("#first",file(before));
    await page.setInputFiles("#second",file(after));
    await page.click("#open");
    await page.waitForSelector("#save:visible");
    assert.match(await page.textContent("#summary"),/\+17/);
    assert.match(await page.textContent("#unmatched"),/extra.test/);
    await page.selectOption("#severity","HIGH");
    await page.selectOption("#category","Cookies");
    await page.fill("#search","r1");
    assert.equal(await page.textContent("#count"),"1 of 2");
    assert.equal(await page.locator("#findings b").count(),0);
    await page.fill("#search","nothing");
    assert.match(await page.textContent("#findings"),/No findings match/);
    const downloaded = page.waitForEvent("download");
    await page.click("#save");
    const data = JSON.parse(await fs.readFile(await (await downloaded).path(),"utf8"));
    assert.equal(data.comparisons.length,2);
    assert.equal(data.comparisons[0].new[0].id,"R3");
    assert.equal(data.comparisons[0].fixed[0].id,"R1");
    await page.click("#reset");
    assert.equal(await page.textContent("#count"),"2 of 2");
    assert.equal(await page.locator("#targets tr").count(),2);
    await page.locator("#targets button").nth(1).press("Enter");
    assert.match(await page.textContent("#context"),/two.test/);
    assert.match(await page.textContent("#findings"),/No new or resolved/);
    assert.match(await page.textContent("#metadata"),/unavailable/);
    await page.selectOption("#threshold","high");
    assert.equal(await page.isVisible("#save"),false);
    await page.click("#open");
    await page.waitForSelector("#message.error");
    assert.match(await page.textContent("#message"),/identical/);
    await page.click("#removeLimits");
    await page.waitForSelector("#save:visible");
    assert.equal(await page.textContent("#decision"),"No CI limits");
    await page.setInputFiles("#first",file(before.slice(0,2)));
    await page.setInputFiles("#second",file(after.slice(0,2)));
    await page.fill("#drop","101");
    await page.click("#open");
    await page.waitForSelector("#message.error");
    assert.equal(await page.isEnabled("#save"),false);
    await page.fill("#drop","0");
    await page.selectOption("#threshold","high");
    await page.click("#open");
    await page.waitForSelector("#save:visible");
    assert.equal(await page.textContent("#decision"),"CI failed");
    assert.match(await page.textContent("#violations"),/1 new finding/);
    await page.click("#copy");
    await page.waitForFunction(()=>document.querySelector("#copied").textContent.includes("copied"));
    assert.equal(await page.evaluate(()=>navigator.clipboard.readText()),"argus-header diff before.json after.json --fail-on-new high --max-score-drop 0");
    for (const width of [1440,768,390,320]) {
      await page.setViewportSize({width,height:900});
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
      if (process.argv[3]) await page.screenshot({path:path.join(process.argv[3],"review"+width+".jpg"), fullPage:true});
    }
    await page.click("#clear");
    assert.equal(await page.inputValue("#first"),"");
    assert.equal(await page.textContent("#findings"),"");
    assert.equal(await page.isVisible("#save"),false);
    assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
    assert.deepEqual(errors,[]);
    console.log("Browser report checks passed.");
  } finally {
    await browser.close();
  }
}
run().catch(err=>{ console.error(err); process.exitCode=1; });

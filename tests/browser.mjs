import { chromium } from "playwright-core";
import { spawn } from "node:child_process";
import { once } from "node:events";
import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
const browser = await chromium.launch(process.env.CHROME ? {executablePath:process.env.CHROME} : {channel:"chrome"});
let native, events="";
try {
  let url = process.env.TEST_URL;
  if (!url) {
    native = spawn("./dist/aof", [], {env:{AOF_MODE:"shadow",AOF_SITE:"1",AOF_SECRET:randomBytes(32).toString("hex"),AOF_ADDR:"127.0.0.1:0"}});
    native.stdout.on("data", data=>events+=data);
    const [line] = await once(native.stderr,"data");
    url = String(line).match(/http:\/\/127.0.0.1:\d+/)[0];
  }
  assert.match(url,/^http:\/\/127\.0\.0\.1:\d+$/);
  for (const width of [1360,390]) {
    const page = await browser.newPage({viewport:{width,height:width===390?844:970}});
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on("pageerror", e=>errors.push(e.message));
    page.on("response",r=>{if(r.status()>=400)errors.push(r.status()+" "+new URL(r.url()).pathname)});
    await page.goto(url);
    await page.waitForFunction(()=>document.documentElement.dataset.feed);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
    await page.evaluate(()=>Promise.all([...document.images].map(i=>{i.loading="eager";return i.decode()})));
    await page.screenshot({path:"dist/site-"+width+".png"});
    const tile=page.locator(".tile").first();
    const title=await tile.locator("h3").textContent();
    await tile.locator("button").click();
    await page.waitForFunction(()=>document.querySelector("#count").textContent==="1");
    await page.locator("a.saves").click();
    assert.equal(await page.locator(".tile").count(),1);
    assert.equal(await tile.locator("h3").textContent(),title);
    await tile.locator("a").click();
    assert.equal(await page.locator("h1").textContent(),title);
    await page.locator("article button").first().click();
    await page.waitForFunction(()=>document.querySelector("#count").textContent==="0");
    await page.locator("#search").fill(title);
    await page.locator("#search").press("Enter");
    await page.waitForURL("**/?q=*");
    assert.equal(await tile.locator("h3").textContent(),title);
    await page.locator(".brand").click();
    await page.locator(".tags a").nth(2).click();
    assert.equal(await page.locator(".tile").count(),3);
    await page.locator("nav a").last().click();
    assert.match(await page.title(),/^About /);
    assert.deepEqual(errors,[]);
    await page.goto(url+"/login");
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
    await page.screenshot({path:"dist/login-"+width+".png"});
    await page.locator("input[name=name]").fill("sam");
    await page.locator("input[name=password]").fill("mistyped");
    await page.locator("button.pill").click();
    assert.match(await page.locator("[role=alert]").textContent(),/incorrect/);
    await page.close();
    console.log("Passed at",width,"px");
  }
  if (native) {
    const closed=once(native,"close");
    native.kill();
    await closed;
    native=undefined;
    const rows=events.trim().split("\n").map(line=>JSON.parse(line));
    assert(rows.some(e=>e.route==="script") && rows.some(e=>e.route==="save"));
    assert(rows.some(e=>e.route==="login" && e.status===401));
    assert(rows.every(e=>!e.qualified && e.level!=="alert"));
    // Browsing the collection and one mistyped login never open a review.
    assert(rows.filter(e=>e.route!=="login").every(e=>e.level==="observe"));
  }
} finally {
  native?.kill();
  await browser.close();
}

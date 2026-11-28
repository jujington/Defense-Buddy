const { chromium } = require("playwright");
const { execFileSync } = require("child_process");
const fs = require("fs");
const ID = process.env.EXT_ID;
const log = (...a) => console.log("[e2e]", ...a);
let fails = 0;
const check = (ok, what) => { console.log(ok ? "  PASS" : "  FAIL", what); if (!ok) fails++; };

async function bannerButton(page, cls) {
  const cdp = await page.context().newCDPSession(page);
  const { root } = await cdp.send("DOM.getDocument", { depth: -1, pierce: true });
  let found = null;
  (function walk(n) {
    if (found || !n) return;
    if (n.nodeName === "BUTTON" && n.attributes && n.attributes.includes("class") && n.attributes[n.attributes.indexOf("class") + 1] === cls) found = n;
    for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) walk(c);
  })(root);
  if (!found) return null;
  const { model } = await cdp.send("DOM.getBoxModel", { backendNodeId: found.backendNodeId });
  const q = model.content;
  return { x: (q[0] + q[4]) / 2, y: (q[1] + q[5]) / 2 };
}
async function bannerText(page) {
  const cdp = await page.context().newCDPSession(page);
  const { root } = await cdp.send("DOM.getDocument", { depth: -1, pierce: true });
  let t = "";
  (function walk(n) { if (!n) return; if (n.nodeType === 3) t += n.nodeValue + " "; for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) walk(c); })(root);
  return t;
}

(async () => {
  const ctx = await chromium.launchPersistentContext(process.env.PROFILE, {
    executablePath: process.env.CHROME || "/usr/bin/google-chrome", headless: false,
    args: [`--disable-extensions-except=${process.env.EXT}`, `--load-extension=${process.env.EXT}`],
    env: process.env,
  });
  let sw = ctx.serviceWorkers()[0] || (await ctx.waitForEvent("serviceworker"));
  check(sw.url().startsWith(`chrome-extension://${ID}/`), "extension loaded with the fixed id " + sw.url());

  const popup = await ctx.newPage();
  await popup.goto(`chrome-extension://${ID}/popup.html`);
  await popup.waitForTimeout(800);
  log("popup:", (await popup.textContent("#host")).trim());
  check((await popup.textContent("#host")).includes("Connected to ABA"), "popup reaches ABA over native messaging");
  // A wrong code is refused.
  await popup.fill("#code", "WRNG-WRNG-WRNG");
  await popup.click("#pairgo"); await popup.waitForTimeout(500);
  check(!(await popup.textContent("#pairmsg")).includes("Paired"), "wrong pairing code refused: " + (await popup.textContent("#pairmsg")));
  const code = execFileSync(process.env.ABA, ["vault", "extension", "pair"], { env: process.env }).toString().match(/[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}/)[0];
  await popup.fill("#code", code);
  await popup.click("#pairgo"); await popup.waitForTimeout(800);
  check((await popup.textContent("#pairmsg")).includes("Paired"), "paired with the code from aba vault extension pair");

  // Before turning it on: nothing is injected.
  const p0 = await ctx.newPage();
  await p0.goto("http://127.0.0.1:8765/signup");
  await p0.fill('input[name=email]', "early@example.com");
  await p0.fill('input[name=pw]', "Early-pass-1234"); await p0.fill('input[name=pw2]', "Early-pass-1234");
  await p0.click("button"); await p0.waitForTimeout(1200);
  check(!(await bannerText(p0)).includes("A Better Antivirus"), "off by default: no offer before you turn it on");
  await p0.close();

  await popup.click("#toggle"); await popup.waitForTimeout(800);
  log("state:", await popup.textContent("#state"));
  check((await popup.textContent("#state")).startsWith("On"), "turned on from the popup");

  // Sign-up: banner on the next page, save.
  const p = await ctx.newPage();
  await p.goto("http://127.0.0.1:8765/signup");
  await p.fill('input[name=email]', "me@example.com");
  await p.fill('input[name=pw]', "Signup-pass-4821"); await p.fill('input[name=pw2]', "Signup-pass-4821");
  await p.click("button");
  await p.waitForURL(/welcome/); await p.waitForTimeout(1500);
  check((await bannerText(p)).includes("Save this new login"), "sign-up offered on the next page");
  const save = await bannerButton(p, "go");
  await p.mouse.click(save.x, save.y); await p.waitForTimeout(1500);
  const t = await bannerText(p);
  check(t.includes("Sent to ABA"), "Save sent it to ABA: " + t.slice(t.indexOf("Sent"), t.indexOf("Sent") + 50));

  // Sign-in form: nothing.
  await p.goto("http://127.0.0.1:8765/login");
  await p.fill('input[name=email]', "me@example.com"); await p.fill('input[name=pw]', "Signup-pass-4821");
  await p.click("button"); await p.waitForURL(/welcome/); await p.waitForTimeout(1500);
  check(!(await bannerText(p)).includes("A Better Antivirus"), "sign-in form ignored");

  // Script-submitted form: nothing.
  await p.goto("http://127.0.0.1:8765/fake"); await p.waitForTimeout(3500);
  check(!(await bannerText(p)).includes("A Better Antivirus"), "form submitted by page script ignored (untrusted event)");

  // Hostile pages: none may get a password you didn't type offered.
  await p.goto("http://127.0.0.1:8765/swap");
  await p.fill('input[name=email]', "me@example.com"); await p.fill('input[name=pw]', "Typed-by-me-5521");
  await p.click("button"); await p.waitForURL(/welcome/); await p.waitForTimeout(1500);
  // ABA reads the form on your click, before the page's swap: what's offered
  // must be what you typed (run.sh checks the inbox for the page's text).
  check((await bannerText(p)).includes("Save this new login"), "page swaps the password on submit: offered (run.sh checks it's what you typed)");
  const sw2 = await bannerButton(p, "go"); await p.mouse.click(sw2.x, sw2.y); await p.waitForTimeout(1200);
  await p.goto("http://127.0.0.1:8765/scripted");
  await p.fill('input[name=email]', "me@example.com"); await p.waitForTimeout(600);
  await p.click("button"); await p.waitForURL(/welcome/); await p.waitForTimeout(1500);
  check(!(await bannerText(p)).includes("A Better Antivirus"), "page fills the password by script: not offered");
  await p.goto("http://127.0.0.1:8765/hidden");
  await p.fill('input[name=note]', "hello");
  await p.click("button"); await p.waitForURL(/welcome/); await p.waitForTimeout(1500);
  check(!(await bannerText(p)).includes("A Better Antivirus"), "hidden, prefilled password fields: not offered");
  // The banner ignores a click in its first 600 ms (a baited click).
  await p.goto("http://127.0.0.1:8765/signup");
  await p.fill('input[name=email]', "bait@example.com");
  await p.fill('input[name=pw]', "Bait-pass-31337"); await p.fill('input[name=pw2]', "Bait-pass-31337");
  await p.click("button"); await p.waitForURL(/welcome/);
  for (let i = 0; i < 40; i++) { if ((await bannerText(p)).includes("Save this new login")) break; await p.waitForTimeout(25); }
  const early = await bannerButton(p, "go");
  if (early) await p.mouse.click(early.x, early.y);
  await p.waitForTimeout(300);
  check(!(await bannerText(p)).includes("Sent to ABA"), "a click in the banner's first 600 ms is ignored");
  const nn = await bannerButton(p, "no"); await p.waitForTimeout(700); if (nn) await p.mouse.click(nn.x, nn.y); await p.waitForTimeout(500);

  // Change form, then "Not now": nothing sent.
  await p.goto("http://127.0.0.1:8765/change");
  await p.fill('input[name=old]', "Signup-pass-4821"); await p.fill('input[name=new]', "Changed-pass-7733"); await p.fill('input[name=new2]', "Changed-pass-7733");
  await p.click("button"); await p.waitForURL(/welcome/); await p.waitForTimeout(1500);
  check((await bannerText(p)).includes("Update this password"), "change form offered as an update");
  const no = await bannerButton(p, "no");
  await p.mouse.click(no.x, no.y); await p.waitForTimeout(800);
  // Change again, and save this time.
  await p.goto("http://127.0.0.1:8765/change");
  await p.fill('input[name=old]', "Signup-pass-4821"); await p.fill('input[name=new]', "Changed-pass-7733"); await p.fill('input[name=new2]', "Changed-pass-7733");
  await p.click("button"); await p.waitForURL(/welcome/); await p.waitForTimeout(1500);
  const s2 = await bannerButton(p, "go");
  await p.mouse.click(s2.x, s2.y); await p.waitForTimeout(1500);
  check((await bannerText(p)).includes("Sent to ABA"), "change saved to ABA");

  // Held offers are forgotten after 60 s.
  await p.goto("http://127.0.0.1:8765/signup");
  await p.fill('input[name=email]', "slow@example.com");
  await p.fill('input[name=pw]', "Slow-pass-99887"); await p.fill('input[name=pw2]', "Slow-pass-99887");
  await p.click("button"); await p.waitForURL(/welcome/);
  await p.waitForTimeout(62000);
  await p.goto("http://127.0.0.1:8765/welcome"); await p.waitForTimeout(1200);
  check(!(await bannerText(p)).includes("Save this new login"), "an unanswered offer is forgotten after 60 s");

  await ctx.close();
  console.log(fails ? `${fails} FAILED` : "ALL PASSED");
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });

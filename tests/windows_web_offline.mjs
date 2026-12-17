// Run via cargo test offline_browser_profiles -- --ignored --nocapture.
// The Rust test exports the real bundle into a unique temporary directory.
// No native registration, saved browser settings, account or network required.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { basename, dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { readFileSync, realpathSync, writeFileSync } from "node:fs";
import { setTimeout as delay } from "node:timers/promises";
import { createServer } from "node:http";
import vm from "node:vm";

const { chromium } = createRequire(import.meta.url)("playwright-core");
const dir = realpathSync(process.argv[2]);
assert.equal(basename(dir), "chromium");
assert.match(basename(dirname(dir)), /^aiu-web-files-\d+-\d+$/);
assert.equal(dirname(dirname(dir)), realpathSync(tmpdir()));
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
assert.equal(manifest.background.service_worker, "worker.js");
// Direct targets cannot resolve. A matching PAC route instead reaches a local
// refusal (or a blocked loopback socket). Neither path can reach a real site.
async function refusalPort() {
  const server = createServer((_req, res) => res.writeHead(502).end());
  server.on("connect", (_req, socket) => socket.end(
    "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"));
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  server.unref();
  return server.address().port;
}
const servicePort = await refusalPort();
const checkPort = await refusalPort();
// Stub only native messaging. The browser handles the actual proxy settings,
// dynamic content script registration, isolated worlds, ports and popup.
const script = join(dir, "worker.js");
writeFileSync(script, `"use strict";
chrome.runtime.connectNative = () => {
  let deliver;
  return {
    onMessage: { addListener: fn => { deliver = fn; } },
    onDisconnect: { addListener() {} },
    postMessage: msg => {
      if (msg.op === "watch") deliver({type:"state", version:1, mode:"FREE", reason:"ready", port:${servicePort}, googleCheck:true});
      if (msg.op === "google" && msg.enable) deliver({type:"google", id:msg.id, route:msg.port, port:${checkPort}});
    }
  };
};
` + readFileSync(script, "utf8"));

async function until(check, description) {
  const end = Date.now() + 12000;
  while (Date.now() < end) {
    if (await check()) return;
    await delay(100);
  }
  assert.fail(description);
}

for (const [name, executablePath] of [
  ["Yandex", join(process.env.ProgramFiles, "Yandex", "YandexBrowser", "Application", "browser.exe")],
  ["Chrome", join(process.env.ProgramFiles, "Google", "Chrome", "Application", "chrome.exe")],
  ["Edge", join(process.env["ProgramFiles(x86)"], "Microsoft", "Edge", "Application", "msedge.exe")]
]) {
  const cdp = name !== "Edge";
  const args = cdp ? ["--enable-unsafe-extension-debugging"] :
    ["--load-extension=" + dir, "--disable-extensions-except=" + dir];
  const context = await chromium.launchPersistentContext("", {
    executablePath, headless: true, ignoreDefaultArgs: ["--disable-extensions"],
    args: [...args, "--no-first-run", "--disable-background-networking", "--disable-sync",
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"]
  });
  try {
    if (cdp) {
      const session = await context.browser().newBrowserCDPSession();
      await session.send("Extensions.loadUnpacked", { path: dir });
      await session.detach();
    }
    const id = "diceibfolnibbacmljalbdofmnagfcoo";
    const ours = w => w.url().startsWith("chrome-extension://" + id + "/");
    const worker = context.serviceWorkers().find(ours) ??
      await context.waitForEvent("serviceworker", { predicate: ours, timeout: 15000 });
    await until(() => worker.evaluate(() => state.reason === "ready"), name + " startup");
    const mode = next => worker.evaluate(async ([next, port]) => {
      onNative({ type: "state", version: 1, mode: next, reason: next === "OFF" ? "off" : "ready",
        port: next === "OFF" ? 0 : port, googleCheck: true });
      await serial;
      return state.reason;
    }, [next, servicePort]);
    const pac = async url => {
      const code = await worker.evaluate(async () =>
        (await chrome.proxy.settings.get({ incognito: false })).value.pacScript.data);
      const sandbox = {};
      vm.runInNewContext(code, sandbox);
      return sandbox.FindProxyForURL(url, new URL(url).hostname);
    };
    const page = await context.newPage();
    const verifyRoute = async (host, proxy) => {
      const tab = await context.newPage();
      try {
        await assert.rejects(tab.goto("https://" + host + "/aiu-offline-test", { timeout: 8000 }),
          proxy ? /net::ERR_(PROXY_CONNECTION_FAILED|TUNNEL_CONNECTION_FAILED)/ : /net::ERR_NAME_NOT_RESOLVED/,
          name + " " + host + " expected " + (proxy ? "proxy" : "direct"));
      } finally {
        await tab.close();
        await page.bringToFront();
      }
    };
    let checks = 0;
    await context.route(/^https?:/, route => {
      const url = new URL(route.request().url());
      if (url.pathname === "/aiu-offline-test") return route.continue();
      // Playwright does not intercept the next hop of an HTTP redirect.
      // Use a separate navigation so both documents stay inside the fixture.
      if (url.hostname === "notebooklm.google.com") return route.fulfill({
        contentType: "text/html", body: '<script>location.replace("https://notebook.google.com/")</script>'
      });
      if (url.pathname === "/sorry/index") checks++;
      const body = '<!doctype html><meta charset="utf-8"><script>' +
        'window.WIZ_global_data = {awbSEf:false, isAgeSupported:false};' +
        'window.initialFlag = window.WIZ_global_data.awbSEf;</script><p>Offline fixture</p>' +
        (url.hostname === "flow.google.com" && url.pathname === "/" ? '<iframe src="/frame"></iframe>' : "");
      return route.fulfill({ status: url.pathname === "/sorry/index" ? 429 : 200, contentType: "text/html", body });
    });
    const flow = "https://flow.google.com/";
    await page.goto(flow);
    assert.equal(await page.evaluate(() => window.initialFlag), false, name);
    assert.equal(await pac(flow), "DIRECT");
    await verifyRoute("flow.google.com", false);
    await verifyRoute("gemini.google.com", true);
    assert.equal(await mode("PAID"), "ready");
    assert.equal(await pac(flow), "PROXY 127.0.0.1:" + servicePort);
    await verifyRoute("flow.google.com", true);
    await verifyRoute("files.eu.oaiusercontent.com", true);
    await verifyRoute("a42.claudeusercontent.com", true);
    await verifyRoute("www.google.com", false);
    await page.reload();
    assert.equal(page.frames().length, 2);
    for (const frame of page.frames()) {
      assert.deepEqual(await frame.evaluate(() => [window.initialFlag, window.WIZ_global_data.isAgeSupported]),
        [true, false], name + " document_start");
    }
    await until(() => worker.evaluate(() => flowPorts.size === 2), name + " frame ports");
    assert.equal(await mode("FREE"), "ready");
    for (const frame of page.frames()) {
      await frame.waitForFunction(() => window.WIZ_global_data.awbSEf === false, null, { timeout: 5000 });
    }
    assert.equal(await mode("PAID"), "ready");
    await page.goto("https://notebooklm.google.com/", { waitUntil: "commit" });
    await page.waitForURL("https://notebook.google.com/");
    assert.equal(page.url(), "https://notebook.google.com/");
    assert.equal(await page.evaluate(() => window.initialFlag), false);
    assert.equal(await pac("https://notebooklm.google.com/"), "PROXY 127.0.0.1:" + servicePort);
    await verifyRoute("notebooklm.google.com", true);
    await verifyRoute("notebook.google.com", true);
    assert.equal(await pac("https://www.google.com/"), "DIRECT");
    await page.goto("https://www.google.com/sorry/index?continue=https%3A%2F%2Fgemini.google.com%2Fapp");
    await until(() => worker.evaluate(() => [...ports.values()].some(p => p.check)), name + " check notice");
    const popupUrl = "chrome-extension://" + id + "/popup.html";
    const opened = context.waitForEvent("page", { predicate: p => p.url() === popupUrl, timeout: 10000 });
    await worker.evaluate(url => chrome.tabs.create({ url, active: false }), popupUrl);
    const popup = await opened;
    const start = popup.getByRole("button", { name: "Проверка через PAID" });
    await start.waitFor({ timeout: 5000 });
    assert.equal(await popup.locator("#services a").count(), 7);
    assert.ok(await popup.evaluate(() => document.body.scrollHeight < 600 &&
      document.body.scrollWidth <= document.body.offsetWidth), name + " popup must fit");
    await start.click({ timeout: 5000 });
    await until(() => checks === 2, name + " single check reload");
    assert.equal(await pac("https://www.google.com/"), "PROXY 127.0.0.1:" + checkPort);
    await verifyRoute("www.google.com", true);
    await page.goto("https://gemini.google.com/app");
    await until(async () => await pac("https://www.google.com/") === "DIRECT", name + " restored route");
    assert.equal(checks, 2);
    await verifyRoute("www.google.com", false);
    assert.equal(await mode("OFF"), "off");
    assert.equal(await worker.evaluate(async () => (await chrome.scripting.getRegisteredContentScripts()).length), 0);
    console.log(name, "passed: browser PAC, Flow bootstrap and teardown, NotebookLM, Google check popup and restore");
  } finally {
    await context.close();
  }
}

// Opt-in Windows live test. Use a test Windows account with both licences,
// no other connected extension profiles, Node and playwright-core. This prepares
// the selected browser's native registration and cycles the shared extension
// switch. Browser history and cookies live only in a new disposable profile.
// node tests/windows_web_smoke.mjs <path-to-unlocker.exe> chrome|edge
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const [binary, browser] = process.argv.slice(2);
assert.equal(process.platform, "win32");
assert.ok(binary && ["chrome", "edge"].includes(browser), "Specify a test executable and chrome or edge");
const { chromium } = createRequire(import.meta.url)("playwright-core");
const cli = (...args) => execFileSync(resolve(binary), ["--browser-web", ...args], {
  encoding: "utf8", windowsHide: true, timeout: 60000
}).trim();
assert.equal(cli("--status"), "OFF", "Do not replace an active browser route");
const dir = cli("--prepare", browser);
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
const key = Buffer.from(manifest.key, "base64");
const id = createHash("sha256").update(key).digest("hex").slice(0, 32)
  .replace(/./g, c => String.fromCharCode(97 + parseInt(c, 16)));
const chrome = browser === "chrome";
// Official Chrome removed --load-extension. CDP extension testing uses a
// private debugging pipe, never a TCP port or the user's normal profile.
const args = chrome ? ["--enable-unsafe-extension-debugging"] :
  ["--load-extension=" + dir, "--disable-extensions-except=" + dir];
const context = await chromium.launchPersistentContext("", {
  channel: chrome ? "chrome" : "msedge", headless: true,
  ignoreDefaultArgs: ["--disable-extensions"],
  args: [...args, "--disable-background-networking", "--disable-sync", "--no-first-run"]
});
let switched = false;
try {
  if (chrome) {
    const session = await context.browser().newBrowserCDPSession();
    const extension = await session.send("Extensions.loadUnpacked", { path: dir });
    assert.equal(extension.id, id);
    await session.detach();
  }
  const ours = w => w.url().startsWith("chrome-extension://" + id + "/");
  const worker = context.serviceWorkers().find(ours) ??
    await context.waitForEvent("serviceworker", { predicate: ours, timeout: 15000 });
  async function waitFor(mode) {
    const limit = Date.now() + 20000;
    let v;
    do {
      v = await worker.evaluate(async () => {
        const cfg = await chrome.proxy.settings.get({ incognito: false });
        return { mode: state.mode, reason: state.reason, control: cfg.levelOfControl,
          proxy: cfg.value.mode, connected: !!channel, listening: !!state.port };
      });
      if (v.mode === mode && v.reason !== "pending") break;
      await delay(250);
    } while (Date.now() < limit);
    assert.equal(v.mode, mode);
    assert.equal(v.connected, true);
    assert.equal(v.reason, mode === "OFF" ? "off" : "ready");
    assert.equal(v.listening, mode !== "OFF");
    return v;
  }
  const before = await waitFor("OFF");
  assert.ok(["system", "direct"].includes(before.proxy), "A custom proxy is already present");
  const icons = await worker.evaluate(() => {
    for (const mode of ["FREE", "PAID"]) {
      for (const [size, image] of Object.entries(toolbarIcon(mode))) {
        const width = Number(size);
        const ink = [];
        for (let p = 0; p < image.data.length; p += 4) {
          if (image.data[p] > 170 && image.data[p + 3] > 180) ink.push((p / 4) % width);
        }
        const columns = new Set(ink);
        const letters = [...columns].filter(x => !columns.has(x - 1));
        if (letters.length !== mode.length || columns.has(0) || columns.has(width - 1)) return false;
      }
    }
    return true;
  });
  assert.ok(icons, "Toolbar text should fit at every supported scale");
  for (const mode of ["FREE", "PAID"]) {
    switched = true;
    assert.equal(cli("--" + mode.toLowerCase()), mode);
    const route = await waitFor(mode);
    assert.equal(route.control, "controlled_by_this_extension");
    for (const [host, via] of [["gemini.google.com", true], ["aistudio.google.com", true],
      ["chatgpt.com", mode === "PAID"], ["claude.ai", mode === "PAID"], ["example.org", false]]) {
      const page = await context.newPage();
      try {
        const url = "https://" + host + (host === "gemini.google.com" ? "/app" : "/");
        // Check an on-origin network response. Chromium can emit an internal
        // redirect without a remote address before it makes a real request.
        const responses = [];
        page.on("response", r => {
          if (r.request().isNavigationRequest() && new URL(r.url()).hostname === host) responses.push(r);
        });
        await page.goto(url, { waitUntil: "commit", timeout: 35000 });
        let status;
        for (const response of responses) {
          const address = await response.serverAddr();
          if (!address?.ipAddress) continue;
          assert.equal(address.ipAddress === "127.0.0.1", via, mode + " " + host);
          status = response.status();
        }
        assert.ok(status, "No peer address for " + host);
        console.log(mode, host, status, via ? "extension" : "normal");
      } finally {
        await page.close();
      }
    }
  }
  assert.equal(cli("--off"), "OFF");
  switched = false;
  assert.deepEqual(await waitFor("OFF"), before);
} finally {
  try {
    if (switched) cli("--off");
  } finally {
    await context.close();
  }
}

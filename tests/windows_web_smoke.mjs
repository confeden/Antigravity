// Opt-in Windows live test. Use a test Windows account with both licences,
// no other connected extension profiles, Node and playwright-core. This prepares
// the selected browser's native registration and cycles the shared extension
// switch. Browser history and cookies live only in a new disposable profile.
// node tests/windows_web_smoke.mjs <path-to-unlocker.exe> chrome|edge|yandex [--current]
// --current uses the prepared registration and never writes to the shared switch.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const [binary, browser, option] = process.argv.slice(2);
assert.equal(process.platform, "win32");
assert.ok(binary && ["chrome", "edge", "yandex"].includes(browser), "Specify a test executable and browser");
assert.ok(!option || option === "--current");
const current = option === "--current";
const { chromium } = createRequire(import.meta.url)("playwright-core");
const cli = (...args) => execFileSync(resolve(binary), ["--browser-web", ...args], {
  encoding: "utf8", windowsHide: true, timeout: 60000
}).trim();
const initial = cli("--status");
if (current) assert.ok(["FREE", "PAID"].includes(initial), "Select a route for the read-only test");
else assert.equal(initial, "OFF", "Do not replace an active browser route");
const dir = current ? join(process.env.LOCALAPPDATA, "AGUnlocker", "web-extension", "chromium") :
  cli("--prepare", browser);
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
const key = Buffer.from(manifest.key, "base64");
const id = createHash("sha256").update(key).digest("hex").slice(0, 32)
  .replace(/./g, c => String.fromCharCode(97 + parseInt(c, 16)));
const useCdp = browser !== "edge";
// Official Chrome and Yandex ignore --load-extension. CDP extension testing uses a
// private debugging pipe, never a TCP port or the user's normal profile.
const args = useCdp ? ["--enable-unsafe-extension-debugging"] :
  ["--load-extension=" + dir, "--disable-extensions-except=" + dir];
const launch = browser === "yandex" ?
  { executablePath: join(process.env.ProgramFiles, "Yandex", "YandexBrowser", "Application", "browser.exe") } :
  { channel: useCdp ? "chrome" : "msedge" };
const context = await chromium.launchPersistentContext("", {
  ...launch, headless: true,
  ignoreDefaultArgs: ["--disable-extensions"],
  args: [...args, "--disable-background-networking", "--disable-sync", "--no-first-run"]
});
let switched = false;
try {
  if (useCdp) {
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
  const before = await waitFor(initial);
  if (!current) assert.ok(["system", "direct"].includes(before.proxy), "A custom proxy is already present");
  const icons = await worker.evaluate(async () => {
    const manifest = chrome.runtime.getManifest();
    const images = manifest.action.default_icon;
    if (!images?.["16"] || !images["32"] || !manifest.icons?.["128"]) return false;
    for (const [size, file] of Object.entries(images)) {
      if (manifest.icons[size] !== file) return false;
      const width = Number(size);
      const bitmap = await createImageBitmap(await (await fetch(chrome.runtime.getURL(file))).blob());
      if (bitmap.width !== width || bitmap.height !== width) return false;
      const ctx = new OffscreenCanvas(width, width).getContext("2d");
      ctx.drawImage(bitmap, 0, 0);
      bitmap.close();
      const image = ctx.getImageData(0, 0, width, width);
      const columns = new Set();
      for (let p = 0; p < image.data.length; p += 4) {
        if (image.data[p] > 170 && image.data[p + 3] > 180) columns.add((p / 4) % width);
      }
      const letters = [...columns].filter(x => !columns.has(x - 1));
      if (letters.length !== 2 || columns.has(0) || columns.has(width - 1)) return false;
    }
    return true;
  });
  assert.ok(icons, "The AI mark must have two distinct letters at every scale");
  for (const mode of current ? [initial] : ["FREE", "PAID"]) {
    if (!current) {
      switched = true;
      assert.equal(cli("--" + mode.toLowerCase()), mode);
    }
    const route = await waitFor(mode);
    assert.equal(route.control, "controlled_by_this_extension");
    assert.equal(await worker.evaluate(() => chrome.action.getBadgeText({})), "");
    for (const [host, via] of [["gemini.google.com", true], ["aistudio.google.com", true],
      ["chatgpt.com", mode === "PAID"], ["claude.ai", mode === "PAID"],
      ["notebooklm.google.com", mode === "PAID"], ["notebook.google.com", mode === "PAID"],
      ["flow.google.com", mode === "PAID"], ["www.flowmusic.app", mode === "PAID"], ["example.org", false]]) {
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
  // Dispatch only to this fixture's worker. A real Windows signal would
  // reach a live user profile if the owner has the same browser open.
  // Yandex opens its internal page without notifying the page-level
  // Playwright session. Verify the actual target in the browser instead.
  const session = await context.browser().newBrowserCDPSession();
  try {
    const pages = async () => (await session.send("Target.getTargets")).targetInfos.filter(t => t.type === "page");
    const previous = new Set((await pages()).map(t => t.targetId));
    await worker.evaluate(() => onNative({ type: "settings" }));
    const until = Date.now() + 10000;
    let manager;
    do {
      manager = (await pages()).find(t => !previous.has(t.targetId) &&
        ["chrome://extensions/", "edge://extensions/", "browser://extensions/"].includes(t.url) &&
        t.title && t.title !== t.url);
      if (manager) break;
      await delay(150);
    } while (Date.now() < until);
    assert.ok(manager, "The extension must open the built-in manager in a new tab");
    console.log("Settings", manager.url, manager.title);
    await session.send("Target.closeTarget", { targetId: manager.targetId });
  } finally {
    await session.detach();
  }
  if (!current) {
    assert.equal(cli("--off"), "OFF");
    switched = false;
    assert.deepEqual(await waitFor("OFF"), before);
  }
  assert.equal(cli("--status"), initial);
} finally {
  try {
    if (switched) cli("--off");
  } finally {
    await context.close();
  }
}

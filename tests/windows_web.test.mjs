// Run with node --test tests/windows_web.test.mjs. No browser, profile or
// network required; the real worker runs against controlled extension events.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import vm from "node:vm";

const asset = name => readFileSync(new URL("../windows/ai-unlocker/" + name, import.meta.url), "utf8");
const worker = asset("worker.js");
const sites = JSON.parse(asset("sites.json"));
const id = "diceibfolnibbacmljalbdofmnagfcoo";
const system = () => ({ value: { mode: "system" }, levelOfControl: "controllable_by_this_extension" });

function event() {
  const handlers = new Map();
  return {
    addListener(fn, filter) { handlers.set(fn, filter); },
    removeListener(fn) { handlers.delete(fn); },
    fire(...args) { return [...handlers.keys()].map(fn => fn(...args)); },
    handlers
  };
}

function port(name, sender) {
  return {
    name, sender, onMessage: event(), onDisconnect: event(), sent: [],
    postMessage(data) { this.sent.push(data); },
    disconnect() { this.onDisconnect.fire(); }
  };
}

async function start({ firefox = false, foreign = system() } = {}) {
  const settings = { onChange: event() };
  let layer, other = foreign, priority = false;
  const calls = [];
  const current = () => priority || !layer ? other : layer;
  settings.get = (_options, done) => done(current());
  settings.set = (data, done) => {
    calls.push(["set", data.scope]);
    layer = { levelOfControl: "controlled_by_this_extension", value: data.value };
    done();
    settings.onChange.fire(current());
  };
  settings.clear = (data, done) => {
    calls.push(["clear", data.scope]);
    const old = current();
    layer = undefined;
    done();
    if (current() !== old) settings.onChange.fire(current());
  };
  const n = port();
  const api = {
    proxy: firefox ? { onRequest: event() } : { settings },
    runtime: {
      id, getURL: name => "chrome-extension://" + id + "/" + name,
      getManifest: () => ({ content_scripts: [{ matches: sites.map(s => "https://" + s.hosts[0] + "/*") }] }),
      connectNative: name => { assert.equal(name, "eu.nova_app.ai_unlocker.web"); return n; },
      onConnect: event(), onStartup: event(), onInstalled: event()
    },
    webRequest: { onResponseStarted: event(), onErrorOccurred: event() },
    alarms: { onAlarm: event(), create: () => {} },
    action: {
      setBadgeText: () => {}, setBadgeBackgroundColor: () => {},
      setTitle: () => {}, setIcon: () => {}
    }
  };
  const ctx = vm.createContext({
    URL, setTimeout, clearTimeout, console: { warn() {} },
    chrome: api, browser: firefox ? api : undefined,
    fetch: async url => {
      assert.equal(url, api.runtime.getURL("sites.json"));
      return { json: async () => sites };
    }
  });
  const run = text => vm.runInContext(text, ctx);
  run(worker);
  async function flush() {
    for (let i = 0; i < 15; ++i) {
      const current = run("serial");
      await current;
      if (current === run("serial")) return;
    }
    assert.fail("proxy setting events must converge");
  }
  await flush();
  assert.equal(JSON.stringify(n.sent), '[{"op":"watch","version":1}]');
  async function send(data) { n.onMessage.fire(data); await flush(); }
  async function route(mode, reason = mode === "OFF" ? "off" : "ready", port = 48191) {
    await send({ type: "state", version: 1, mode, reason, port: reason === "ready" ? port : 0 });
  }
  function page(url, tab = 9) {
    const p = port("page", { id, url, tab: { id: tab }, frameId: 0 });
    api.runtime.onConnect.fire(p);
    return p;
  }
  function pac() {
    const result = {};
    vm.runInNewContext(current().value.pacScript.data, result);
    return url => result.FindProxyForURL(url, new URL(url).hostname);
  }
  async function external(value, wins) {
    other = value;
    priority = wins;
    settings.onChange.fire(current());
    await flush();
  }
  return { api, run, flush, native: n, send, route, page, current, calls, pac, external, layer: () => layer };
}

test("unpacked Chromium public key and native origin have the same stable ID", () => {
  const digest = createHash("sha256").update(Buffer.from(asset("chromium-key.txt").trim(), "base64")).digest("hex");
  const actual = digest.slice(0, 32).replace(/./g, c => String.fromCharCode(97 + parseInt(c, 16)));
  assert.equal(actual, id);
  const rust = readFileSync(new URL("../src/browser_web.rs", import.meta.url), "utf8");
  assert.ok(rust.includes('const CHROME_ID: &str = "' + actual + '"'));
});

test("toolbar labels keep separate glyphs and a clear margin at each display scale", async () => {
  const h = await start();
  const draw = h.run("drawLabel");
  for (const size of [16, 20, 24, 28, 32, 40, 48, 64]) {
    for (const mode of ["AI", "FREE", "PAID"]) {
      const columns = new Set();
      draw({ fillRect(x, y, width, height) {
        assert.ok([x, y, width, height].every(Number.isInteger));
        assert.ok(x > 0 && y > 0 && width > 0 && height > 0);
        assert.ok(x + width < size && y + height < size);
        for (let col = x; col < x + width; col++) columns.add(col);
      } }, mode, size);
      assert.equal([...columns].filter(x => !columns.has(x - 1)).length, mode.length, mode + " " + size);
    }
  }
});

test("Chromium routes only tier-eligible HTTPS/WSS hosts and never gives matched requests a direct fallback", async () => {
  const h = await start();
  await h.route("FREE");
  assert.equal(h.current().value.pacScript.mandatory, true);
  let choose = h.pac();
  for (const site of sites) {
    for (const host of site.hosts) {
      assert.equal(choose("https://" + host + "/"), site.free ? "PROXY 127.0.0.1:48191" : "DIRECT");
    }
  }
  for (const url of ["https://example.org/", "https://accounts.google.com/", "https://www.gstatic.com/",
                     "http://gemini.google.com/", "https://gemini.google.com:8443/", "https://gemini.google.com.fake/",
                     "https://localhost/", "https://chatgpt.com/", "https://claude.ai/", "wss://ws.chatgpt.com/"]) {
    assert.equal(choose(url), "DIRECT", url);
  }
  await h.route("PAID", "ready", 49555);
  choose = h.pac();
  for (const url of ["https://Gemini.google.com./", "https://aistudio.google.com:443/",
                     "https://chatgpt.com/", "wss://ws.chatgpt.com/socket", "https://claude.ai/"]) {
    assert.equal(choose(url), "PROXY 127.0.0.1:49555", url);
  }
  assert.equal(choose("https://x.claude.ai/"), "DIRECT");
  await h.route("OFF");
  assert.deepEqual(h.current(), system());
  assert.ok(h.calls.every(([, scope]) => scope === "regular_only"));
});

test("a third-party PAC, fixed proxy, automatic proxy or policy remains intact", async () => {
  for (const [mode, level] of [["fixed_servers", "controllable_by_this_extension"], ["pac_script", "controllable_by_this_extension"],
                                ["auto_detect", "controllable_by_this_extension"], ["direct", "not_controllable"],
                                ["system", "controlled_by_other_extensions"]]) {
    const foreign = { value: { mode }, levelOfControl: level };
    const h = await start({ foreign });
    await h.route("FREE");
    assert.equal(h.run("state.reason"), "conflict");
    const page = h.page("https://gemini.google.com/app");
    assert.match(page.sent.at(-1).warning, /прокси/i);
    assert.doesNotMatch(page.sent.at(-1).warning, /VPN/);
    await h.route("OFF");
    assert.equal(page.sent.at(-1).warning, "");
    assert.equal(h.current(), foreign);
    assert.ok(!h.calls.some(([op]) => op === "set"));
  }
});

test("an active Windows system proxy or unverified WPAD never gets overwritten", async () => {
  const h = await start();
  for (const reason of ["pending", "unknown", "system", "license", "legacy", "listener"]) {
    await h.route("FREE", reason);
    assert.equal(h.layer(), undefined);
    assert.equal(h.run("state.reason"), reason);
  }
  assert.ok(!h.calls.some(([op]) => op === "set"));
  await h.route("PAID");
  assert.ok(h.layer());
  await h.route("PAID", "system");
  assert.equal(h.layer(), undefined);
  assert.match(h.page("https://claude.ai/").sent.at(-1).warning, /Windows/);
});

test("control lost mid-session clears only the hidden AI Unlocker layer", async () => {
  const h = await start();
  await h.route("FREE");
  const managed = { levelOfControl: "not_controllable", value: { mode: "pac_script" } };
  await h.external(managed, true);
  assert.equal(h.layer(), undefined);
  assert.equal(h.current(), managed);
  assert.equal(h.run("state.reason"), "conflict");
  await h.route("OFF");
  await h.external(system(), false);
  assert.deepEqual(h.current(), system());
  assert.equal(h.layer(), undefined);
});

test("Firefox installs only the eligible per-request listener and leaves private and unrelated traffic alone", async () => {
  const h = await start({ firefox: true });
  const request = h.api.proxy.onRequest;
  const ask = (url, incognito = false) => request.fire({ url, incognito })[0];
  await h.route("FREE");
  assert.equal(request.handlers.size, 1);
  assert.equal(ask("https://gemini.google.com/").host, "127.0.0.1");
  assert.equal(ask("https://aistudio.google.com/").port, 48191);
  for (const url of ["https://example.org/", "https://chatgpt.com/", "https://claude.ai/",
                     "https://aistudio.google.com:8443/", "http://gemini.google.com/"]) assert.equal(ask(url), undefined);
  assert.equal(ask("https://gemini.google.com/", true), undefined);
  assert.ok([...request.handlers.values()][0].urls.every(h => !h.includes("chatgpt") && !h.includes("claude")));
  await h.route("PAID", "ready", 51112);
  assert.equal(request.handlers.size, 1);
  assert.equal(ask("https://claude.ai/").port, 51112);
  assert.equal(ask("wss://ws.chatgpt.com/").port, 51112);
  await h.route("OFF");
  assert.equal(request.handlers.size, 0);
  assert.deepEqual(h.calls, []);
});

test("warnings are site- and tab-scoped; only a verified browser socket is called VPN", async () => {
  const h = await start();
  await h.route("FREE");
  const gemini = h.page("https://gemini.google.com/app/private?token=never-send");
  const studio = h.page("https://aistudio.google.com/", 10);
  const gpt = h.page("https://chatgpt.com/", 11);
  const response = h.api.webRequest.onResponseStarted;
  response.fire({ tabId: 9, url: "https://gemini.google.com/app/private?token=never-send", ip: "192.0.2.1" });
  await h.flush();
  assert.match(gemini.sent.at(-1).warning, /без AI Unlocker/);
  assert.doesNotMatch(gemini.sent.at(-1).warning, /идёт через ваш VPN/);
  const report = h.native.sent.at(-1);
  assert.deepEqual(Object.keys(report).sort(), ["id", "ip", "op", "site"]);
  assert.ok(!JSON.stringify(h.native.sent).includes("never-send"));
  await h.send({ type: "evidence", id: report.id, site: "gemini", vpn: true });
  assert.match(gemini.sent.at(-1).warning, /идёт через ваш VPN/);
  assert.equal(studio.sent.at(-1).warning, "");
  assert.equal(gpt.sent.at(-1).warning, "");
  response.fire({ tabId: 9, url: "https://gemini.google.com/app", ip: "127.0.0.1" });
  await h.flush();
  assert.equal(gemini.sent.at(-1).warning, "");
  await h.send({ type: "failed", site: "chatgpt", port: 48191 });
  assert.equal(gpt.sent.at(-1).warning, "");
  await h.route("OFF");
  assert.equal(gemini.sent.at(-1).warning, "");
});

test("malformed states and stale VPN or gateway events do not change a new route", async () => {
  const h = await start();
  await h.route("FREE");
  const page = h.page("https://gemini.google.com/app");
  h.api.webRequest.onResponseStarted.fire({ tabId: 9, url: "https://gemini.google.com/app", ip: "192.0.2.2" });
  const report = h.native.sent.at(-1);
  await h.route("PAID", "ready", 51234);
  await h.send({ type: "evidence", site: report.site, id: report.id, vpn: true });
  await h.send({ type: "failed", site: report.site, port: 48191 });
  for (const port of [0, -1, 80, 99999, "8123", 4567.5]) await h.route("FREE", "ready", port);
  assert.equal(h.run("state.mode"), "PAID");
  assert.equal(h.run("failures.size"), 0);
  assert.doesNotMatch(page.sent.at(-1).warning, /VPN/);
  h.native.disconnect();
  await h.flush();
  assert.equal(h.layer(), undefined);
  assert.equal(h.run("state.reason"), "unavailable");
  assert.match(page.sent.at(-1).warning, /Нет связи/);
});

test("a verdict before document_start updates the badge on attach and clears it on tab close", async () => {
  const h = await start();
  let badge;
  h.api.action.setBadgeText = ({ text }) => { badge = text; };
  await h.route("FREE");
  const normal = badge; // The Node mock has no OffscreenCanvas and uses a short label.
  assert.notEqual(normal, "!");
  const url = "https://gemini.google.com/app";
  h.api.webRequest.onResponseStarted.fire({ tabId: 9, url, ip: "192.0.2.1" });
  const request = h.native.sent.at(-1);
  await h.send({ type: "evidence", id: request.id, site: "gemini", vpn: true });
  const page = h.page(url);
  await h.flush();
  assert.match(page.sent.at(-1).warning, /идёт через ваш VPN/);
  assert.equal(badge, "!");
  page.disconnect();
  await h.flush();
  assert.equal(badge, normal);
});

test("OFF stays quiet, reconnect restores the route, and a real VPN verdict refines a proxy conflict", async () => {
  const h = await start();
  await h.route("OFF");
  const page = h.page("https://aistudio.google.com/new?prompt=example");
  const response = h.api.webRequest.onResponseStarted;
  const frame = { tabId: 9, url: "https://aistudio.google.com/new", ip: "192.0.2.3" };
  response.fire(frame);
  assert.equal(page.sent.at(-1).warning, "");
  assert.equal(h.native.sent.length, 1);
  assert.equal(h.run("JSON.stringify([...ports.values()]).includes('prompt')"), false);
  await h.route("FREE", "system");
  response.fire(frame);
  const report = h.native.sent.at(-1);
  await h.send({ type: "evidence", id: report.id, site: "studio", vpn: true });
  assert.match(page.sent.at(-1).warning, /VPN, без AI Unlocker/);
  assert.match(page.sent.at(-1).warning, /прокси сохранены/);
  h.native.disconnect();
  await h.flush();
  assert.match(page.sent.at(-1).warning, /Нет связи/);
  h.api.alarms.onAlarm.fire({ name: "aiu-reconnect" });
  await h.route("FREE");
  assert.equal(h.pac()(frame.url), "PROXY 127.0.0.1:48191");
  response.fire({ ...frame, ip: "127.0.0.1" });
  await h.flush();
  assert.equal(page.sent.at(-1).warning, "");
});

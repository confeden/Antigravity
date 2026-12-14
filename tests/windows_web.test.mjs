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

async function start({ foreign = system() } = {}) {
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
    proxy: { settings },
    runtime: {
      id, getURL: name => "chrome-extension://" + id + "/" + name,
      getManifest: () => ({ content_scripts: [{ matches: sites.map(s => "https://" + s.hosts[0] + "/*") }] }),
      connectNative: name => { assert.equal(name, "eu.nova_app.ai_unlocker.web"); return n; },
      onConnect: event(), onStartup: event(), onInstalled: event()
    },
    webRequest: { onBeforeRequest: event(), onResponseStarted: event(), onErrorOccurred: event() },
    tabs: { onRemoved: event(), onUpdated: event(), query: async () => [{ id: 9 }] },
    alarms: { onAlarm: event(), create: () => {} },
    action: {
      setBadgeText: () => {}, setBadgeBackgroundColor: () => {},
      setTitle: () => {}, setIcon: () => {}
    }
  };
  const ctx = vm.createContext({
    URL, setTimeout, clearTimeout, console: { warn() {} },
    chrome: api,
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

test("all modes and warnings leave the toolbar at AI", async () => {
  const h = await start();
  const updates = [];
  h.api.action.setBadgeText = ({ text }) => updates.push(text);
  h.api.action.setIcon = () => updates.push("redrawn");
  assert.doesNotMatch(worker, /setIcon\(|setBadgeBackgroundColor\(/);
  assert.equal((worker.match(/setBadgeText\(/g) || []).length, 1);
  assert.match(worker, /setBadgeText\(\{ text: "" \}\)/);
  for (const [mode, reason] of [["FREE", "ready"], ["PAID", "ready"], ["PAID", "system"],
    ["FREE", "license"], ["OFF", "off"]]) await h.route(mode, reason);
  assert.deepEqual(updates, []);
});

test("the desktop setup signal opens only the built-in extensions manager", async () => {
  const h = await start();
  const urls = [];
  h.api.tabs = { create: async ({ url }) => { urls.push(url); } };
  await h.route("OFF");
  await h.send({ type: "settings", url: "https://example.org/" });
  assert.deepEqual(urls, ["chrome://extensions/"]);
  assert.equal(h.layer(), undefined);
  assert.equal(h.run("state.mode"), "OFF");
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

test("a named VPN verdict stays with its tab and disappears when the tab closes", async () => {
  const h = await start();
  let title;
  h.api.action.setTitle = data => { title = data.title; };
  await h.route("FREE");
  const url = "https://gemini.google.com/app";
  h.api.webRequest.onResponseStarted.fire({ tabId: 9, url, ip: "192.0.2.1" });
  const request = h.native.sent.at(-1);
  await h.send({ type: "evidence", id: request.id, site: "gemini", vpn: true, product: "HAPP" });
  const page = h.page(url);
  const studio = h.page("https://aistudio.google.com/", 14);
  await h.flush();
  assert.match(page.sent.at(-1).warning, /идёт через HAPP/);
  assert.equal(studio.sent.at(-1).warning, "");
  assert.match(title, /через HAPP/);
  assert.match(h.run("popupState().text"), /через HAPP/);
  page.disconnect();
  await h.flush();
  assert.equal(title, "AI Unlocker");
  assert.doesNotMatch(h.run("popupState().text"), /HAPP/);
});

test("only confirmed VPN traffic gets a product name and malformed labels stay private", async () => {
  const h = await start();
  await h.route("PAID", "system");
  const url = "https://claude.ai/";
  const page = h.page(url);
  for (const [vpn, product] of [[false, "HAPP"], [true, "Adapter: local/path"], [true, "Tailscale"]]) {
    h.api.webRequest.onResponseStarted.fire({ tabId: 9, url, ip: "192.0.2.6" });
    const { id } = h.native.sent.at(-1);
    await h.send({ type: "evidence", id, site: "claude", vpn, product });
    const text = page.sent.at(-1).warning;
    if (!vpn) assert.doesNotMatch(text, /HAPP|ваш VPN/);
    else if (product === "Tailscale") assert.match(text, /через Tailscale, без AI Unlocker/);
    else {
      assert.match(text, /ваш VPN/);
      assert.doesNotMatch(text, /Adapter|local/);
    }
  }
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

test("a failed background tunnel never turns a successful page or the popup into an outage", async () => {
  const h = await start();
  await h.route("PAID");
  const url = "https://chatgpt.com/";
  const one = h.page(url, 9);
  const two = h.page(url, 10);
  for (const tabId of [9, 10]) {
    const frame = { tabId, requestId: "ok-" + tabId, url, type: "main_frame", ip: "127.0.0.1" };
    h.api.webRequest.onBeforeRequest.fire(frame);
    h.api.webRequest.onResponseStarted.fire(frame);
  }
  // Old hosts can send this for a preconnect, an asset or a closed socket.
  await h.send({ type: "failed", site: "chatgpt", port: 48191 });
  assert.equal(one.sent.at(-1).warning, "");
  assert.equal(two.sent.at(-1).warning, "");
  assert.equal(h.run("popupState(9).warning"), false);
  assert.equal(h.run("popupState().warning"), false);
});

test("only the failed top-level request warns, and retry, tab close and route changes clear it", async () => {
  const h = await start();
  await h.route("PAID");
  const url = "https://gemini.google.com/app";
  const one = h.page(url, 9);
  const two = h.page(url, 10);
  const frame = { tabId: 9, type: "main_frame", requestId: "one", url };
  const error = { ...frame, error: "net::ERR_TUNNEL_CONNECTION_FAILED" };
  const { onBeforeRequest: begin, onErrorOccurred: fail, onResponseStarted: response } = h.api.webRequest;
  for (const details of [{ ...error, tabId: -1 }, { ...error, incognito: true },
    { ...error, type: "image" }, { ...error, error: "net::ERR_ABORTED" }]) {
    begin.fire(details);
    fail.fire(details);
    await h.flush();
    assert.equal(h.run("popupState(9).warning"), false);
  }
  begin.fire(frame);
  fail.fire(error);
  await h.flush();
  assert.match(one.sent.at(-1).warning, /открыть страницу/);
  assert.equal(two.sent.at(-1).warning, "");
  assert.equal(h.run("popupState(9).warning"), true);
  assert.equal(h.run("popupState(10).warning"), false);
  assert.equal(h.run("popupState().warning"), false);
  const popup = port("popup", { id, url: h.api.runtime.getURL("popup.html") });
  h.api.runtime.onConnect.fire(popup);
  h.api.tabs.onUpdated.fire(9, { status: "loading" }, { url });
  h.api.tabs.onUpdated.fire(9, { status: "complete" }, { url });
  await h.flush();
  assert.equal(popup.sent.at(-1).warning, true);
  const retry = { ...frame, requestId: "two" };
  begin.fire(retry);
  fail.fire(error);
  response.fire({ ...retry, ip: "127.0.0.1" });
  fail.fire({ ...error, requestId: retry.requestId });
  await h.flush();
  assert.equal(one.sent.at(-1).warning, "");
  assert.equal(popup.sent.at(-1).warning, false);
  for (const reset of [
    () => response.fire({ ...frame, fromCache: true }),
    () => h.api.tabs.onUpdated.fire(9, { status: "loading" }),
    () => h.api.tabs.onRemoved.fire(9),
    () => h.route("FREE", "ready", 50111)
  ]) {
    begin.fire(frame);
    fail.fire(error);
    await h.flush();
    assert.equal(popup.sent.at(-1).warning, true);
    await reset();
    await h.flush();
    assert.equal(popup.sent.at(-1).warning, false);
  }
  fail.fire(error);
  await h.flush();
  assert.equal(popup.sent.at(-1).warning, false);
});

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

async function start({ foreign = system(), manifestVersion } = {}) {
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
  const alarmCalls = [];
  const registered = new Map();
  const api = {
    proxy: { settings },
    scripting: {
      async registerContentScripts(scripts) {
        for (const script of scripts) {
          assert.ok(!registered.has(script.id));
          registered.set(script.id, script);
        }
      },
      async getRegisteredContentScripts({ ids }) { return [...registered.values()].filter(s => ids.includes(s.id)); },
      async unregisterContentScripts({ ids }) { for (const name of ids) registered.delete(name); }
    },
    runtime: {
      id, getURL: name => "chrome-extension://" + id + "/" + name,
      getManifest: () => ({ ...(manifestVersion ? { version: manifestVersion } : {}), content_scripts: [{ matches: sites.flatMap(s =>
        [s.hosts[0], ...s.aliases || []].map(h => "https://" + h + "/*")) }] }),
      connectNative: name => { assert.equal(name, "eu.nova_app.ai_unlocker.web"); return n; },
      onConnect: event(), onStartup: event(), onInstalled: event()
    },
    webRequest: { onBeforeRequest: event(), onResponseStarted: event(), onErrorOccurred: event() },
    tabs: { onRemoved: event(), onUpdated: event(), query: async () => [{ id: 9 }],
      reload: async (tab, options) => calls.push(["reload", tab, options.bypassCache]) },
    alarms: { onAlarm: event(), create: (name, options) => { alarmCalls.push([name, options.delayInMinutes]); } },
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
  assert.equal(
    JSON.stringify(n.sent),
    JSON.stringify([manifestVersion ? { op: "watch", version: 1, extVersion: manifestVersion } : { op: "watch", version: 1 }])
  );
  async function send(data) { n.onMessage.fire(data); await flush(); }
  async function route(mode, reason = mode === "OFF" ? "off" : "ready", port = 48191) {
    await send({ type: "state", version: 1, mode, reason, port: reason === "ready" ? port : 0, googleCheck: true });
  }
  function page(url, tab = 9) {
    const p = port("page", { id, url, tab: { id: tab }, frameId: 0 });
    api.runtime.onConnect.fire(p);
    return p;
  }
  async function popup() {
    const p = port("popup", { id, url: api.runtime.getURL("popup.html") });
    api.runtime.onConnect.fire(p);
    await flush();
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
  return { api, registered, run, flush, native: n, send, route, page, popup, current, calls, alarmCalls, pac, external, layer: () => layer };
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

test("PAID service origins, redirects, file hosts and streaming stay within their DNS boundaries", async () => {
  const h = await start();
  const services = ["Gemini", "Google AI Studio", "Notebook", "Google Flow", "Google Flow Music", "ChatGPT", "Claude"];
  assert.deepEqual(sites.map(s => s.name), services);
  const popupHtml = asset("popup.html");
  for (const site of sites) {
    assert.ok(popupHtml.includes(`id="ic-${site.key}"`), `missing icon symbol for ${site.key}`);
  }
  assert.deepEqual(sites.filter(s => s.free).map(s => s.key), ["gemini", "studio"]);
  const paid = [
    "https://notebooklm.google.com/notebook/1", "https://notebook.google.com/",
    "https://notebooklm.google/", "https://notebook.google/", "https://notebooklm-pa.googleapis.com/",
    "https://labs.google/fx/tools/flow", "https://flow.google.com/",
    "https://www.flowmusic.app/session", "https://flowmusic.app/", "https://sb.flowmusic.app/auth/v1/token",
    "https://media.flowmusic.app/clips/1.m4a", "https://flowmusic.google/", "https://producer.ai/",
    "https://aisandbox-pa-webchannel.clients6.google.com/", "https://auth.openai.com/",
    "https://api.chatgpt.com/", "wss://realtime.chatgpt.com/", "https://files.eu.oaiusercontent.com/",
    "https://static-42.oaistatic.com/", "https://api.anthropic.com/",
    "wss://bridge.claudeusercontent.com/", "https://random-artifact.claudeusercontent.com/",
    "https://s-cdn.anthropic.com/", "https://assets-proxy.anthropic.com/"
  ];
  for (const mode of ["FREE", "PAID"]) {
    await h.route(mode);
    const choose = h.pac();
    const proxy = "PROXY 127.0.0.1:48191";
    for (const url of paid) assert.equal(choose(url), mode === "PAID" ? proxy : "DIRECT", url);
    for (const site of sites) {
      for (const host of site.hosts) {
        assert.equal(choose("https://" + host + "/"), mode === "PAID" || site.free ? proxy : "DIRECT", host);
      }
    }
    assert.equal(choose("https://aisandbox-pa.googleapis.com/"), proxy, "existing Studio backend");
    for (const url of ["https://www.google.com/", "https://accounts.google.com/", "https://drive.google.com/",
      "https://other.googleapis.com/", "https://www.gstatic.com/", "https://openai.com/",
      "https://fakenotebook.google.com/", "https://notebook.google.com.evil.example/",
      "https://other.flowmusic.app/", "https://flowmusic.app.evil.example/",
      "https://other.claude.ai/", "https://notclaudeusercontent.com/", "https://x..claudeusercontent.com/",
      "https://a.oaiusercontent.com.example.org/", "http://x.oaistatic.com/", "https://a.oaistatic.com:8443/",
      "https://-bad.oaistatic.com/", "https://bad-.claudeusercontent.com/",
      "https://" + "a".repeat(64) + ".oaiusercontent.com/", "https://" + "a.".repeat(122) + "oaistatic.com/"]) {
      assert.equal(choose(url), "DIRECT", url);
    }
    const view = h.run("popupState(9)");
    assert.equal(view.services.length, 7);
    for (const [i, item] of view.services.entries()) {
      assert.equal(item.key, sites[i].key);
      assert.equal(item.enabled, i < 2 || mode === "PAID");
      assert.equal(item.paidOnly, !item.enabled);
      assert.equal(new URL(item.url).hostname, sites[i].hosts[0]);
    }
  }
});

test("NotebookLM navigation warnings follow the old and current web origins, never the API", async () => {
  const h = await start();
  await h.route("FREE", "system");
  const pages = ["notebook.google.com", "notebooklm.google.com", "notebooklm.google", "notebook.google",
    "notebooklm-pa.googleapis.com"].map((host, i) => h.page("https://" + host + "/", i + 1));
  assert.ok(pages.every(p => !p.sent.at(-1).warning));
  await h.route("PAID", "system");
  for (const page of pages.slice(0, -1)) assert.match(page.sent.at(-1).warning, /прокси/);
  assert.equal(pages.at(-1).sent.at(-1).warning, "");
});

const challenge = "https://www.google.com/sorry/index?continue=https%3A%2F%2Fgemini.google.com%2Fapp&q=not-for-native";

test("Flow bootstrap and frame lifetimes are tied to the active PAID route", async () => {
  const h = await start();
  await h.route("FREE");
  assert.equal(h.registered.size, 0);
  for (const stop of ["FREE", "OFF", "system", "conflict", "disconnect"]) {
    await h.route("PAID");
    assert.equal(h.registered.size, 2);
    for (const script of h.registered.values()) {
      assert.deepEqual([...script.matches], ["https://flow.google.com/*"]);
      assert.equal(script.runAt, "document_start");
      assert.equal(script.persistAcrossSessions, false);
      assert.equal(script.allFrames, true);
      assert.equal(script.world, script.js[0] === "flow.js" ? "MAIN" : "ISOLATED");
    }
    const connection = port("flow", { id, url: "https://flow.google.com/project", frameId: 7, tab: { id: 9 } });
    let closed = false;
    connection.onDisconnect.addListener(() => { closed = true; });
    h.api.runtime.onConnect.fire(connection);
    assert.equal(closed, false);
    if (stop === "system") await h.route("PAID", "system");
    else if (stop === "disconnect") h.native.disconnect();
    else if (stop === "conflict") await h.external({ levelOfControl: "not_controllable", value: { mode: "direct" } }, true);
    else await h.route(stop);
    await h.flush();
    assert.equal(h.registered.size, 0, stop);
    assert.ok(closed, stop);
    if (stop === "conflict") await h.external(system(), false);
  }
});

test("Flow changes only a known writable UI flag and restores the current data on disconnect", () => {
  const script = asset("flow.js");
  const window = new EventTarget();
  const document = new EventTarget();
  const context = vm.createContext({ window, document, location: { origin: "https://flow.google.com" } });
  vm.runInContext(script, context);
  const first = { awbSEf: false, other: 12, isAgeSupported: false, availabilityState: "UNAVAILABLE" };
  window.WIZ_global_data = first;
  assert.equal(first.awbSEf, true);
  assert.equal(first.isAgeSupported, false);
  assert.equal(first.availabilityState, "UNAVAILABLE");
  first.awbSEf = false;
  assert.equal(first.awbSEf, true);
  const next = { awbSEf: false, other: "untouched" };
  window.WIZ_global_data = next;
  assert.equal(first.awbSEf, false);
  assert.equal(next.awbSEf, true);
  assert.equal(next.other, "untouched");
  document.dispatchEvent(new Event("aiu-flow-stop"));
  assert.equal(next.awbSEf, false);
  assert.equal(window.WIZ_global_data, next);
  window.WIZ_global_data = first;
  assert.equal(first.awbSEf, false);
  assert.doesNotMatch(script, /XMLHttpRequest|\.fetch\b|document\.cookie|chrome\./);
});

test("unrecognized Flow builds and denied script permissions leave other PAID routes usable", async () => {
  for (const data of [{}, { awbSEf: "unknown" }, Object.freeze({ awbSEf: false })]) {
    const window = Object.assign(new EventTarget(), { WIZ_global_data: data });
    const before = JSON.stringify(data);
    vm.runInNewContext(asset("flow.js"), { window, document: new EventTarget(), location: { origin: "https://flow.google.com" } });
    assert.equal(JSON.stringify(window.WIZ_global_data), before);
    window.dispatchEvent(new Event("pagehide"));
    assert.equal(window.WIZ_global_data, data);
  }
  const h = await start();
  h.api.scripting.registerContentScripts = async () => { throw new Error("site access withheld"); };
  await h.route("PAID");
  assert.match(h.page("https://flow.google.com/").sent.at(-1).warning, /модуль Google Flow/);
  assert.match(h.run("popupState(9).text"), /модуль Google Flow/);
  assert.equal(h.pac()("https://chatgpt.com/"), "PROXY 127.0.0.1:48191");
  assert.equal(h.page("https://notebook.google.com/").sent.at(-1).warning, "");
});

test("Google check requires an eligible top-level page, a ready PAID host and an explicit active popup click", async () => {
  const h = await start();
  await h.route("PAID");
  const popup = await h.popup();
  for (const url of ["https://www.google.com/search?q=normal", challenge.replace("www.", "evil."),
    challenge.replace("gemini.google.com", "gemini.google.com.fake"), challenge.replace("gemini.", "accounts."),
    challenge.replace("https%3A", "http%3A"), challenge.replace("gemini.", "other%40gemini."),
    challenge.replace("gemini.google.com", "gemini.google.com%3A444"), challenge + "&continue=https://flow.google.com",
    challenge.replace("index?", "index-alt?"), challenge.replace("https://www.", "http://www.")]) {
    const page = h.page(url);
    assert.equal(page.sent.at(-1).warning, "", url);
    assert.equal(popup.sent.at(-1).google, "");
    popup.onMessage.fire({ op: "googleStart" });
    await h.flush();
    assert.equal(h.native.sent.length, 1);
    page.disconnect();
  }
  const other = h.page(challenge, 10);
  other.onMessage.fire({ op: "googleStart" });
  popup.onMessage.fire({ op: "googleStart" });
  await h.flush();
  assert.equal(h.native.sent.length, 1);
  const page = h.page(challenge);
  assert.match(page.sent.at(-1).warning, /проверку/);
  assert.equal(popup.sent.at(-1).google, "start");
  assert.match(popup.sent.at(-1).text, /включая поиск/);
  assert.equal(h.pac()(challenge), "DIRECT");
  for (const [mode, reason] of [["FREE", "ready"], ["PAID", "system"], ["OFF", "off"]]) {
    await h.route(mode, reason);
    assert.equal(popup.sent.at(-1).google, "");
    popup.onMessage.fire({ op: "googleStart" });
    await h.flush();
    assert.equal(h.native.sent.length, 1);
  }
  await h.send({ type: "state", version: 1, mode: "PAID", reason: "ready", port: 48191 });
  assert.equal(popup.sent.at(-1).google, "", "do not send a new operation to an old native host");
});

test("Google check replaces only our PAC, reloads once, and restores search on completion, stop, expiry or tab close", async () => {
  for (const end of ["leave", "stop", "expire", "close", "switch", "disconnect", "conflict"]) {
    const h = await start();
    await h.route("PAID");
    const page = h.page(challenge);
    const popup = await h.popup();
    const original = h.current().value.pacScript.data;
    const clears = () => h.calls.filter(c => c[0] === "clear").length;
    const before = clears();
    popup.onMessage.fire({ op: "googleStart" });
    await h.flush();
    assert.equal(JSON.stringify(h.native.sent.at(-1)), '{"op":"google","id":1,"port":48191,"enable":true}');
    assert.ok(!JSON.stringify(h.native.sent).includes("not-for-native"));
    assert.equal(h.pac()(challenge), "DIRECT", "wait for native confirmation");
    await h.send({ type: "google", id: 1, route: 40000, port: 49400 });
    assert.equal(h.pac()(challenge), "DIRECT");
    await h.send({ type: "google", id: 1, route: 48191, port: 49400 });
    await h.send({ type: "google", id: 1, route: 48191, port: 49400 });
    const choose = h.pac();
    assert.equal(choose(challenge), "PROXY 127.0.0.1:49400");
    assert.equal(choose("https://www.google.com/search"), "PROXY 127.0.0.1:49400");
    assert.equal(choose("https://gemini.google.com/app"), "PROXY 127.0.0.1:48191");
    for (const url of ["https://accounts.google.com/", "https://www.google.com:8443/", "wss://www.google.com/",
      "https://www.google.com.evil.example/", "https://www.google.ru/"]) assert.equal(choose(url), "DIRECT");
    assert.deepEqual(h.calls.filter(c => c[0] === "reload"), [["reload", 9, true]]);
    assert.equal(popup.sent.at(-1).google, "stop");
    assert.equal(clears(), before);
    const expired = { Date: { now: () => Date.now() + 181000 } };
    vm.runInNewContext(h.current().value.pacScript.data, expired);
    assert.equal(expired.FindProxyForURL("https://www.google.com/", "www.google.com"), "DIRECT");
    if (end === "leave") {
      page.disconnect();
      h.api.tabs.onUpdated.fire(9, { status: "complete" }, {});
    } else if (end === "stop") popup.onMessage.fire({ op: "googleStop" });
    else if (end === "expire") await h.send({ type: "google", id: 1, route: 48191, port: 0 });
    else if (end === "close") h.api.tabs.onRemoved.fire(9);
    else if (end === "switch") await h.route("FREE", "ready", 49300);
    else if (end === "disconnect") h.native.disconnect();
    else await h.external({ levelOfControl: "not_controllable", value: { mode: "fixed_servers" } }, true);
    await h.flush();
    assert.equal(h.run("google"), undefined);
    if (["conflict", "disconnect"].includes(end)) assert.equal(h.layer(), undefined);
    else {
      assert.equal(h.pac()(challenge), "DIRECT");
      if (end !== "switch") {
        assert.equal(h.current().value.pacScript.data, original);
        assert.equal(clears(), before);
      }
    }
  }
});

test("Google check startup and reload failures restore the normal routes and show a useful recovery", async () => {
  for (const port of [0, 49400]) {
    const h = await start();
    await h.route("PAID");
    const page = h.page(challenge);
    const popup = await h.popup();
    h.api.tabs.reload = async () => { throw new Error("tab no longer available"); };
    popup.onMessage.fire({ op: "googleStart" });
    await h.flush();
    await h.send({ type: "google", id: 1, route: 48191, port });
    assert.match(page.sent.at(-1).warning, /Не удалось/);
    assert.equal(h.pac()(challenge), "DIRECT");
    assert.equal(h.pac()("https://gemini.google.com/app"), "PROXY 127.0.0.1:48191");
  }
});

test("a late Google reply cannot enable or end a later check on the same route", async () => {
  const h = await start();
  await h.route("PAID");
  h.page(challenge);
  const popup = await h.popup();
  for (const op of ["googleStart", "googleStop", "googleStart"]) {
    popup.onMessage.fire({ op });
    await h.flush();
  }
  const current = h.native.sent.at(-1).id;
  assert.equal(current, 2);
  await h.send({ type: "google", id: 1, route: 48191, port: 49400 });
  assert.equal(h.pac()(challenge), "DIRECT");
  await h.send({ type: "google", id: current, route: 48191, port: 49401 });
  await h.send({ type: "google", id: 1, route: 48191, port: 0 });
  assert.equal(h.pac()(challenge), "PROXY 127.0.0.1:49401");
  assert.equal(h.calls.filter(c => c[0] === "reload").length, 1);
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

test("reconnect uses bounded backoff and resets after a handshake or popup retry", async () => {
  const h = await start();
  // 4 consecutive disconnects without any valid state handshake:
  // delays must be 1, 5, 15 minutes and then stop scheduling alarms.
  for (let i = 0; i < 4; i++) {
    h.native.disconnect();
    await h.flush();
    if (i < 3) {
      h.api.alarms.onAlarm.fire({ name: "aiu-reconnect" });
      await h.flush();
    }
  }
  assert.deepEqual(h.alarmCalls, [
    ["aiu-reconnect", 1],
    ["aiu-reconnect", 5],
    ["aiu-reconnect", 15]
  ]);

  // Popup retry resets backoff and reconnects immediately.
  const popup = await h.popup();
  popup.onMessage.fire({ op: "retry" });
  await h.flush();
  h.native.disconnect();
  await h.flush();
  assert.deepEqual(h.alarmCalls.at(-1), ["aiu-reconnect", 1]);

  // Valid state message also resets backoff.
  h.api.alarms.onAlarm.fire({ name: "aiu-reconnect" });
  await h.flush();
  h.native.disconnect();
  await h.flush();
  assert.deepEqual(h.alarmCalls.at(-1), ["aiu-reconnect", 5]);

  h.api.alarms.onAlarm.fire({ name: "aiu-reconnect" });
  await h.route("FREE");
  h.native.disconnect();
  await h.flush();
  assert.deepEqual(h.alarmCalls.at(-1), ["aiu-reconnect", 1]);
});

test("composed Nova pacUrl updates in place, rejects unsafe URLs, and falls back to system on OFF", async () => {
  const h = await start();
  const url1 = "http://127.0.0.1:48191/pac?v=0123456789abcdef";
  const url2 = "http://127.0.0.1:48191/pac?v=fedcba9876543210";

  await h.send({ type: "state", version: 1, mode: "PAID", reason: "ready", port: 48191, pacUrl: url1, googleCheck: true });
  assert.equal(h.current().value.mode, "pac_script");
  assert.equal(h.current().value.pacScript.url, url1);
  assert.equal(h.current().value.pacScript.mandatory, true);
  assert.equal(h.current().value.pacScript.data, undefined);
  assert.equal(h.registered.size, 2);

  // Unsafe / mismatched URLs are rejected without disturbing active routing.
  for (const bad of [
    "https://127.0.0.1:48191/pac?v=abc123",
    "http://127.0.0.1:49999/pac?v=abc123",
    "http://example.com:48191/pac?v=abc123",
    "http://127.0.0.1:48191/other?v=abc123",
  ]) {
    await h.send({ type: "state", version: 1, mode: "PAID", reason: "ready", port: 48191, pacUrl: bad, googleCheck: true });
    assert.equal(h.current().value.pacScript.url, url1, bad);
  }

  // In-place Nova PAC refresh updates url without calling clear or unregistering Flow scripts.
  const clearsBefore = h.calls.filter(([op]) => op === "clear").length;
  await h.send({ type: "state", version: 1, mode: "PAID", reason: "ready", port: 48191, pacUrl: url2, googleCheck: true });
  assert.equal(h.current().value.pacScript.url, url2);
  assert.equal(h.calls.filter(([op]) => op === "clear").length, clearsBefore);
  assert.equal(h.registered.size, 2);

  // Switching back to standalone PAC (Nova exited) replaces in place without calling clear.
  await h.send({ type: "state", version: 1, mode: "PAID", reason: "ready", port: 48191, googleCheck: true });
  assert.equal(h.current().value.pacScript.url, undefined);
  assert.equal(typeof h.current().value.pacScript.data, "string");
  assert.equal(h.calls.filter(([op]) => op === "clear").length, clearsBefore);

  // OFF clears the extension proxy so the browser immediately falls back to system (Nova PAC).
  await h.route("OFF");
  assert.deepEqual(h.current(), system());
  assert.equal(h.registered.size, 0);
});

test("sends loaded manifest version in watch handshake when available", async () => {
  const h = await start({ manifestVersion: "2.43.0" });
  assert.equal(
    JSON.stringify(h.native.sent),
    '[{"op":"watch","version":1,"extVersion":"2.43.0"}]'
  );
});

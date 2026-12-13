// Run with node --test tests/gemini_tab.test.mjs. No browser, profile or network.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const asset = name => readFileSync(new URL("../linux/gemini-tab/" + name, import.meta.url), "utf8");
const manifest = JSON.parse(asset("manifest.json"));
const id = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex")
  .slice(0, 32).replace(/./g, c => String.fromCharCode(97 + parseInt(c, 16)));
const origin = "chrome-extension://" + id + "/";
const ready = { route: "PAID", port: 41919, hosts: ["gemini.google.com"] };
const direct = { value: { mode: "system" }, levelOfControl: "controllable_by_this_extension" };

// Deliberately use non-zero bearings and a descender. The worker must fit the
// visible ink, including text outside the nominal origin, in its own square.
class Canvas {
  constructor(width, height) {
    this.width = width;
    this.height = height;
  }
  getContext() { return this; }
  beginPath() {}
  roundRect() {}
  fill() { this.background = this.fillStyle; }
  measureText(word) {
    return { actualBoundingBoxLeft: -3, actualBoundingBoxRight: word.length * 52,
      actualBoundingBoxAscent: 51, actualBoundingBoxDescent: 5 };
  }
  translate(x, y) { this.x = x; this.y = y; }
  scale(x, y) { this.sx = x; this.sy = y; }
  fillText(word, x, y) {
    const m = this.measureText(word);
    this.word = word;
    this.left = this.x + (x - m.actualBoundingBoxLeft) * this.sx;
    this.right = this.x + (x + m.actualBoundingBoxRight) * this.sx;
    this.top = this.y + (y - m.actualBoundingBoxAscent) * this.sy;
    this.bottom = this.y + (y + m.actualBoundingBoxDescent) * this.sy;
  }
  getImageData() { return this; }
}

function event() {
  let listener;
  return { addListener(fn) { listener = fn; }, fire(...args) { return listener(...args); } };
}

async function setup({ initial = direct, reply = ready, canvas = Canvas } = {}) {
  const state = { config: initial, opens: 0, sets: 0, clears: 0, disconnects: 0, badge: "" };
  const port = {
    onMessage: event(), onDisconnect: event(),
    postMessage(request) {
      assert.equal(request.op, "open");
      assert.equal(request.system, true);
      queueMicrotask(() => port.onMessage.fire(reply));
    },
    disconnect() { state.disconnects++; }
  };
  const settings = {
    onChange: event(),
    get(_, done) { done(state.config); },
    set({ scope, value }, done) {
      assert.equal(scope, "regular_only");
      state.config = { value, levelOfControl: "controlled_by_this_extension" };
      state.sets++;
      done();
    },
    clear({ scope }, done) {
      assert.equal(scope, "regular_only");
      if (state.config.levelOfControl === "controlled_by_this_extension") state.config = direct;
      state.clears++;
      done();
    }
  };
  const chrome = {
    proxy: { settings, onProxyError: event() },
    runtime: {
      id, getURL: name => origin + name, onMessage: event(), onStartup: event(),
      connectNative(name) {
        assert.equal(name, "eu.nova_app.ai_unlocker.gemini");
        state.opens++;
        return port;
      }
    },
    tabs: { onRemoved: event(), onReplaced: event(), get: async id => ({ id }),
      create: async details => { state.created = details; } },
    action: {
      onClicked: event(), setBadgeBackgroundColor: async () => {},
      setIcon: async ({ imageData }) => { state.icons = imageData; },
      setTitle: async ({ title }) => { state.title = title; },
      setBadgeText: async ({ text }) => { state.badge = text; }
    }
  };
  const ctx = vm.createContext({ chrome, setTimeout, clearTimeout, OffscreenCanvas: canvas });
  vm.runInContext(asset("worker.js"), ctx);
  const settle = () => vm.runInContext("pending", ctx);
  const open = n => new Promise(resolve => {
    const sender = { id, url: origin + "open.html", tab: { id: n, incognito: false } };
    assert.equal(chrome.runtime.onMessage.fire({ op: "open" }, sender, resolve), true);
  });
  await settle();
  return { state, chrome, port, open, settle };
}

test("manifest identifies only our native origin and asks for no page access", () => {
  assert.equal(manifest.name, "AI Unlocker");
  const native = readFileSync(new URL("../src/gemini_tab.rs", import.meta.url), "utf8");
  assert.ok(native.includes('"' + origin + '"'));
  assert.equal(manifest.incognito, "not_allowed");
  assert.deepEqual(manifest.permissions.sort(), ["nativeMessaging", "proxy"]);
  for (const prop of ["host_permissions", "content_scripts", "externally_connectable"]) {
    assert.equal(manifest[prop], undefined);
  }
});

test("one click opens an ordinary tab, two tabs share one mandatory route until the last closes", async () => {
  const { chrome, open, state, settle } = await setup();
  chrome.action.onClicked.fire({ incognito: true, windowId: 1 });
  assert.equal(state.created, undefined);
  chrome.action.onClicked.fire({ incognito: false, windowId: 7 });
  assert.equal(state.created.url, origin + "open.html");
  assert.equal(state.created.windowId, 7);
  const replies = await Promise.all([open(1), open(2)]);
  assert.ok(replies.every(r => r.ready));
  assert.equal(state.opens, 1);
  assert.equal(state.sets, 1);
  assert.equal(state.badge, "");
  assert.match(state.title, /AI Unlocker · PAID/);
  const pac = state.config.value.pacScript;
  assert.equal(pac.mandatory, true);
  const route = vm.runInNewContext(pac.data + "\nFindProxyForURL");
  assert.equal(route("", "GEMINI.GOOGLE.COM."), "PROXY 127.0.0.1:41919");
  for (const name of ["sub.gemini.google.com", "gemini.google.com.example", "accounts.google.com"]) {
    assert.equal(route("", name), "DIRECT");
  }
  chrome.tabs.onReplaced.fire(3, 2);
  chrome.tabs.onRemoved.fire(2);
  chrome.tabs.onRemoved.fire(1);
  await settle();
  assert.equal(state.clears, 0);
  chrome.tabs.onRemoved.fire(3);
  await settle();
  assert.equal(state.config, direct);
  assert.equal(state.disconnects, 1);
  assert.equal(state.badge, "");
  assert.equal(state.title, manifest.action.default_title);
});

test("the whole route word stays inside the icon at every scale", async () => {
  for (const route of ["PAID", "FREE"]) {
    const { state, open, chrome, settle } = await setup({ reply: { ...ready, route } });
    assert.equal(state.icons[16].word, "AI");
    assert.ok((await open(12)).ready);
    assert.ok(state.title.includes(route));
    assert.equal(state.badge, "", "Chrome must not draw a second, clipped badge");
    for (const size of [16, 20, 24, 28, 32, 40, 48, 64]) {
      const icon = state.icons[size];
      assert.deepEqual([icon.width, icon.height], [size, size]);
      assert.equal(icon.word, route);
      assert.equal(icon.background, route === "PAID" ? "#164bb5" : "#00694a");
      assert.ok(icon.left > 0 && icon.top > 0 && icon.right < size && icon.bottom < size);
      assert.ok(icon.right - icon.left > size * 0.85);
      assert.ok(Math.abs(icon.left + icon.right - size) < 0.001);
      assert.ok(Math.abs(icon.top + icon.bottom - size) < 0.001);
    }
    chrome.tabs.onRemoved.fire(12);
    await settle();
    assert.equal(state.icons[16].word, "AI");
    assert.equal(state.title, manifest.action.default_title);
  }
});

test("a missing canvas keeps the route switch and cleanup usable", async () => {
  const { state, open, chrome, settle } = await setup({ canvas: null });
  assert.ok((await open(9)).ready);
  assert.equal(state.badge, "P");
  assert.match(state.title, /PAID/);
  chrome.tabs.onRemoved.fire(9);
  await settle();
  assert.equal(state.badge, "");
  assert.equal(state.config, direct);
  assert.equal(state.disconnects, 1);
});

test("another extension or a proxy policy wins without any setting writes", async () => {
  for (const initial of [
    { ...direct, levelOfControl: "controlled_by_other_extensions" },
    { ...direct, levelOfControl: "not_controllable" },
    { ...direct, value: { mode: "fixed_servers" } },
    { ...direct, value: { mode: "pac_script" } },
    { ...direct, value: { mode: "auto_detect" } }
  ]) {
    const { state, open } = await setup({ initial });
    assert.ok((await open(1)).error);
    assert.equal(state.config, initial);
    assert.equal(state.opens + state.sets + state.clears, 0);
  }
});

test("a missing licence or malformed native reply never launches Gemini", async () => {
  for (const reply of [{ error: "unavailable" }, { ...ready, port: 0 },
    { ...ready, route: "other" }, { ...ready, hosts: ["*.google.com"] }]) {
    const { state, open } = await setup({ reply });
    assert.ok((await open(5)).error);
    assert.equal(state.sets, 0);
    assert.equal(state.disconnects, 1);
    assert.equal(state.config, direct);
  }
});

test("native host loss and browser restart clear owned settings only", async () => {
  const old = { value: { mode: "pac_script" }, levelOfControl: "controlled_by_this_extension" };
  const { state, open, port, settle, chrome } = await setup({ initial: old });
  assert.equal(state.config, direct);
  assert.ok((await open(9)).ready);
  port.onDisconnect.fire();
  await settle();
  assert.equal(state.config, direct);
  assert.equal(state.badge, "!");
  assert.ok((await open(10)).ready);
  const managed = { ...direct, levelOfControl: "not_controllable" };
  state.config = managed;
  chrome.proxy.settings.onChange.fire();
  await settle();
  assert.equal(state.config, managed);
  assert.equal(state.disconnects, 2);
});

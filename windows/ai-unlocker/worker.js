"use strict";

const firefox = typeof browser !== "undefined" && !!browser.proxy?.onRequest;
const api = firefox ? browser : chrome;
const nativeName = "eu.nova_app.ai_unlocker.web";
const scope = "regular_only";
const reconnectAlarm = "aiu-reconnect";
const messages = {
  off: "Расширение выключено. Выберите FREE или PAID в AI Unlocker.",
  pending: "Проверяем настройки подключения…",
  ready: "Маршрут включён для выбранных сервисов. Остальные сайты открываются как обычно.",
  system: "В Windows уже настроен прокси или сценарий PAC. AI Unlocker сохранил его. Эта страница открывается без AI Unlocker.",
  conflict: "Прокси браузера уже настроен или управляется другим расширением. Настройки сохранены. Эта страница открывается без AI Unlocker.",
  unknown: "Не удалось проверить настройки прокси Windows. AI Unlocker оставил подключение без изменений.",
  legacy: "Отключите прежний маршрут всех сайтов в AI Unlocker на вкладке «Интеграция».",
  license: "Проверьте лицензию в AI Unlocker. Маршрут браузера сейчас выключен.",
  listener: "Локальное подключение к AI Unlocker недоступно. Переключите режим в приложении.",
  unavailable: "Нет связи с приложением. В AI Unlocker откройте «Интеграция» → «Браузеры» и подключите этот браузер ещё раз.",
  failed: "Нет соединения с сервером AI Unlocker. Проверьте лицензию и доступ в интернет. Если включён VPN, проверьте его исключения.",
  bypass: "Эта страница открылась без AI Unlocker. Обновите её. Если включён VPN или другой прокси, проверьте его настройки.",
  vpn: "Трафик этой страницы идёт через ваш VPN. AI Unlocker не используется. Добавьте браузер в исключения VPN или отключите VPN и обновите страницу.",
  vpnProxy: "Трафик этой страницы идёт через ваш VPN, без AI Unlocker. Настройки прокси сохранены. Отключите VPN или проверьте прокси и обновите страницу.",
  refresh: "Маршрут изменился. Обновите страницу, чтобы использовать AI Unlocker.",
  setup: "Не удалось применить маршрут. Проверьте доступ расширения к сайтам и настройки прокси браузера."
};
const ports = new Map();
const evidence = new Map();
const failures = new Map();
const waiting = new Map();
let serial = Promise.resolve();
let channel;
let sites = [];
let requested = { mode: "OFF", reason: "pending", port: 0 };
let state = { ...requested };
let pac = "";
let firefoxHandler;
let sequence = 0;
let initialized = false;
let iconLabel;

function allowed(site, mode) {
  return mode === "PAID" || (mode === "FREE" && site.free);
}

function pageHost(url) {
  try {
    const target = new URL(url);
    if (target.protocol !== "https:" || target.port) return undefined;
    return target.hostname;
  } catch {
    return undefined;
  }
}

function siteFor(url) {
  const host = pageHost(url);
  return sites.find(s => s.hosts[0] === host);
}

function hostsFor(groups, mode) {
  return groups.filter(s => allowed(s, mode)).flatMap(s => s.hosts);
}

function buildPac(groups, mode, port) {
  const hosts = hostsFor(groups, mode);
  if (!Number.isInteger(port) || port < 1024 || port > 65535 ||
      !hosts.length || hosts.some(h => !/^[a-z0-9.-]+$/.test(h))) throw new Error("Invalid route");
  // Chromium sanitizes paths for HTTPS, but preserves non-default ports.
  // Never include a direct fallback for a matched destination.
  return "function FindProxyForURL(url,host){\n" +
    "host=host.toLowerCase().replace(/\\.$/,'');\n" +
    "if (!/^(https|wss):\\/\\/[^\\/:?#]+(:443)?([\\/?#]|$)/i.test(url)) return 'DIRECT';\n" +
    "return " + JSON.stringify(hosts) + ".indexOf(host)!==-1?'PROXY 127.0.0.1:" + port + "':'DIRECT';\n}";
}

function firefoxProxy(hosts, port, details) {
  if (details.incognito) return undefined;
  const url = new URL(details.url);
  if (!["https:", "wss:"].includes(url.protocol) || url.port ||
      !hosts.includes(url.hostname.replace(/\.$/, ""))) return undefined;
  return { type: "http", host: "127.0.0.1", port };
}

function setting(method, details) {
  return new Promise((resolve, reject) => {
    api.proxy.settings[method](details, result => {
      if (api.runtime.lastError) reject(new Error("Proxy setting unavailable"));
      else resolve(result);
    });
  });
}

function owns(value, expected) {
  return !!expected && value.levelOfControl === "controlled_by_this_extension" &&
    value.value?.mode === "pac_script" && value.value.pacScript?.data === expected;
}

function available(value) {
  return value.levelOfControl === "controllable_by_this_extension" &&
    ["direct", "system"].includes(value.value?.mode);
}

async function release() {
  if (firefox) {
    if (firefoxHandler) api.proxy.onRequest.removeListener(firefoxHandler);
    firefoxHandler = undefined;
  } else {
    // This removes only our regular-profile layer, including a dormant layer
    // under a higher-priority policy. Never restore a snapshot over a user edit.
    pac = "";
    await setting("clear", { scope });
  }
}

async function activate(next) {
  if (firefox) {
    const hosts = hostsFor(sites, next.mode);
    const filter = hosts.flatMap(h => ["https://" + h + "/*", "wss://" + h + "/*"]);
    firefoxHandler = details => firefoxProxy(hosts, next.port, details);
    api.proxy.onRequest.addListener(firefoxHandler, { urls: filter });
    return;
  }
  const current = await setting("get", { incognito: false });
  if (!available(current)) return "conflict";
  const script = buildPac(sites, next.mode, next.port);
  await setting("set", { scope, value: { mode: "pac_script", pacScript: { data: script, mandatory: true } } });
  pac = script;
  if (!owns(await setting("get", { incognito: false }), pac)) {
    await release();
    return "conflict";
  }
}

// At 16px a font renderer may merge adjacent letters or drop horizontal
// strokes entirely. Snap a small, fixed alphabet to the physical pixel grid.
function drawLabel(ctx, label, size) {
  const narrow = size === 16;
  const glyphs = {
    A: narrow ? ["010","101","101","111","101","101","101"] : ["0110","1001","1001","1111","1001","1001","1001"],
    I: ["1","1","1","1","1","1","1"],
    P: narrow ? ["110","101","101","110","100","100","100"] : ["1110","1001","1001","1110","1000","1000","1000"],
    D: narrow ? ["110","101","101","101","101","101","110"] : ["1110","1001","1001","1001","1001","1001","1110"],
    F: narrow ? ["11","10","10","11","10","10","10"] : ["111","100","100","111","100","100","100"],
    R: narrow ? ["110","101","101","110","101","101","101"] : ["1110","1001","1001","1110","1010","1001","1001"],
    E: narrow ? ["111","100","100","111","100","100","111"] : ["1111","1000","1000","1110","1000","1000","1111"]
  };
  const rows = glyphs.A.map((_, y) => [...label].map(ch => glyphs[ch][y]).join("0"));
  const width = Math.min(size - 2, Math.round(size * (label === "AI" ? 0.62 : 0.90)));
  const height = Math.round(size * (label === "AI" ? 0.64 : 0.45));
  const left = col => Math.floor((size - width) / 2) + Math.round(col * width / rows[0].length);
  const top = row => Math.floor((size - height) / 2) + Math.round(row * height / rows.length);
  ctx.fillStyle = "#fff";
  rows.forEach((row, y) => {
    for (let x = 0; x < row.length; ++x) {
      if (row[x] === "1") ctx.fillRect(left(x), top(y), left(x + 1) - left(x), top(y + 1) - top(y));
    }
  });
}

function toolbarIcon(mode) {
  const label = mode === "OFF" ? "AI" : mode;
  const color = { PAID: "#164bb5", FREE: "#00694a", AI: "#233654" }[label];
  const images = {};
  for (const size of [16, 20, 24, 28, 32, 40, 48, 64]) {
    const ctx = new OffscreenCanvas(size, size).getContext("2d");
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.roundRect(0, 0, size, size, size / 5);
    ctx.fill();
    drawLabel(ctx, label, size);
    images[size] = ctx.getImageData(0, 0, size, size);
  }
  return images;
}

function warning(reason) {
  return !["pending", "off", "ready"].includes(reason);
}

function pageReason(entry) {
  if (!entry.site || !allowed(entry.site, state.mode)) return "";
  const result = evidence.get(entry.tab);
  if (result?.site === entry.site.key && result.reason === "vpn") {
    return ["conflict", "system"].includes(state.reason) ? "vpnProxy" : "vpn";
  }
  if (warning(state.reason)) return state.reason;
  if (state.reason !== "ready") return "";
  if (result?.site === entry.site.key && result.reason) return result.reason;
  return failures.has(entry.site.key) ? "failed" : "";
}

function popupState() {
  const problem = [...ports.values()].map(pageReason).find(r => ["vpn", "vpnProxy", "bypass"].includes(r));
  const reason = problem || (state.reason === "ready" && failures.size ? "failed" : state.reason);
  return {
    mode: state.mode, text: messages[reason], warning: warning(reason), unavailable: reason === "unavailable",
    services: sites.map(site => ({
      name: site.name, url: site.url, paidOnly: !site.free && state.mode !== "PAID",
      enabled: state.reason === "ready" && allowed(site, state.mode)
    }))
  };
}

function publish() {
  for (const [port, entry] of ports) {
    try {
      if (entry.popup) port.postMessage(popupState());
      else port.postMessage({ warning: messages[pageReason(entry)] || "" });
    } catch {
      ports.delete(port); // Tab closed between the network event and delivery.
    }
  }
}

async function display() {
  publish();
  const view = popupState();
  let badge = view.warning ? "!" : "";
  const label = state.reason === "ready" ? state.mode : "OFF";
  if (label !== iconLabel) {
    try {
      await api.action.setIcon({ imageData: toolbarIcon(label) });
      iconLabel = label;
    } catch {
      console.warn("AI Unlocker: toolbar graphics unavailable, using a short label.");
      if (!badge && label !== "OFF") badge = label[0];
    }
  }
  await Promise.all([
    api.action.setBadgeBackgroundColor({ color: view.warning ? "#ae3326" : "#164bb5" }),
    api.action.setBadgeText({ text: badge }),
    api.action.setTitle({ title: "AI Unlocker · " + (view.warning ? view.text : label) })
  ]);
}

function enqueue(task) {
  serial = serial.then(task).catch(async () => {
    console.warn("AI Unlocker: route setup failed.");
    try { await release(); } catch { console.warn("AI Unlocker: could not clear the extension proxy."); }
    state = { ...requested, reason: "setup" };
    publish();
    await api.action.setBadgeText({ text: "!" });
  });
}

async function apply(next) {
  requested = next;
  const changed = state.mode !== next.mode || state.port !== next.port || state.reason !== next.reason;
  if (!changed && state.reason !== "conflict") return;
  await release();
  evidence.clear();
  failures.clear();
  waiting.clear();
  let reason = next.reason;
  if (reason === "ready") {
    reason = await activate(next) || "ready";
    if (reason === "ready") {
      for (const entry of ports.values()) {
        if (entry.site && allowed(entry.site, next.mode)) {
          evidence.set(entry.tab, { site: entry.site.key, reason: "refresh" });
        }
      }
    }
  }
  state = { ...next, reason };
  await display();
}

function validState(msg) {
  return msg.type === "state" && msg.version === 1 && ["OFF", "FREE", "PAID"].includes(msg.mode) &&
    ["ready", "pending", "license", "system", "unknown", "listener", "legacy", "off"].includes(msg.reason) &&
    (msg.mode === "OFF") === (msg.reason === "off") &&
    (msg.reason === "ready" ? Number.isInteger(msg.port) && msg.port >= 1024 && msg.port <= 65535 : msg.port === 0);
}

function onNative(msg) {
  if (validState(msg)) return enqueue(() => apply(msg));
  if (msg.type === "failed" && msg.port === state.port && state.reason === "ready" &&
      sites.some(s => s.key === msg.site && allowed(s, state.mode))) {
    failures.set(msg.site, true);
    return enqueue(display);
  }
  if (msg.type === "evidence") {
    const pending = waiting.get(msg.id);
    waiting.delete(msg.id);
    if (!pending || pending.site !== msg.site || pending !== evidence.get(pending.tab)) return;
    if (msg.vpn === true) pending.reason = "vpn";
    return enqueue(display);
  }
}

function disconnected() {
  channel = undefined;
  // Keep the intended mode only for notifying already affected pages. Drop
  // our proxy immediately. A subsequent native handshake supplies fresh state.
  enqueue(() => apply({ mode: requested.mode, reason: "unavailable", port: 0 }));
  api.alarms.create(reconnectAlarm, { delayInMinutes: 1 });
}

function connect() {
  if (!initialized || channel) return;
  try {
    const active = api.runtime.connectNative(nativeName);
    channel = active;
    active.onMessage.addListener(msg => { if (channel === active) onNative(msg); });
    active.onDisconnect.addListener(() => {
      void api.runtime.lastError;
      if (channel === active) disconnected();
    });
    active.postMessage({ op: "watch", version: 1 });
  } catch {
    disconnected();
  }
}

api.runtime.onConnect.addListener(port => {
  const sender = port.sender;
  if (sender?.id !== api.runtime.id || sender.tab?.incognito) return port.disconnect();
  const popup = port.name === "popup" && sender.url === api.runtime.getURL("popup.html");
  if (!popup && (port.name !== "page" || sender.frameId !== 0 || !sender.tab)) return port.disconnect();
  const host = popup ? undefined : pageHost(sender.url);
  const entry = { popup, tab: sender.tab?.id, site: sites.find(s => s.hosts[0] === host), host };
  ports.set(port, entry);
  port.onDisconnect.addListener(() => {
    ports.delete(port);
    if (!popup && ![...ports.values()].some(p => p.tab === entry.tab)) {
      enqueue(display);
      // A replacement document may attach just after the old one leaves.
      setTimeout(() => {
        if (![...ports.values()].some(p => p.tab === entry.tab)) {
          evidence.delete(entry.tab);
        }
      }, 2000);
    }
  });
  if (popup) {
    port.onMessage.addListener(msg => { if (msg.op === "retry") connect(); });
    connect();
  }
  // The main-frame response can precede the document_start port. Refresh
  // the toolbar when a verdict first becomes visible to a page.
  if (!popup && evidence.has(entry.tab)) enqueue(display);
  else publish();
});

const pages = api.runtime.getManifest().content_scripts[0].matches;
const pageFilter = { urls: pages, types: ["main_frame"] };
api.webRequest.onResponseStarted.addListener(details => {
  if (state.mode === "OFF" || details.tabId < 0 || details.fromCache || details.incognito) return;
  const site = siteFor(details.url);
  if (!site || !allowed(site, state.mode)) return;
  const local = details.ip === "127.0.0.1" || details.ip === "::1" ||
    (details.proxyInfo?.host === "127.0.0.1" && details.proxyInfo?.port === state.port);
  const remote = !local && details.ip && /^[a-f0-9:.]{2,45}$/i.test(details.ip);
  const observation = { tab: details.tabId, site: site.key, reason: remote && state.reason === "ready" ? "bypass" : "" };
  evidence.set(details.tabId, observation);
  if (local && state.reason === "ready") failures.delete(site.key);
  if (remote && channel) {
    const id = sequence = (sequence + 1) >>> 0;
    waiting.set(id, observation);
    if (waiting.size > 64) waiting.delete(waiting.keys().next().value);
    channel.postMessage({ op: "observe", id, site: site.key, ip: details.ip });
  }
  enqueue(display);
}, pageFilter);
api.webRequest.onErrorOccurred.addListener(details => {
  const site = siteFor(details.url);
  if (state.reason !== "ready" || !site || !allowed(site, state.mode) || details.incognito) return;
  if (/PROXY|TUNNEL|CONNECTION_REFUSED/.test(details.error || "")) {
    failures.set(site.key, true);
    enqueue(display);
  }
}, pageFilter);

if (!firefox) {
  api.proxy.settings.onChange.addListener(() => enqueue(async () => {
    if (requested.reason !== "ready") return;
    const current = await setting("get", { incognito: false });
    if (owns(current, pac)) return;
    if (state.reason === "ready") {
      await release();
      state = { ...requested, reason: "conflict" };
      return display();
    }
    if (state.reason === "conflict" && available(current)) await apply(requested);
  }));
}
api.alarms.onAlarm.addListener(alarm => { if (alarm.name === reconnectAlarm) connect(); });
api.runtime.onStartup.addListener(connect);
api.runtime.onInstalled.addListener(connect);

enqueue(async () => {
  await release();
  sites = await (await fetch(api.runtime.getURL("sites.json"))).json();
  for (const entry of ports.values()) {
    if (!entry.popup) entry.site = sites.find(s => s.hosts[0] === entry.host);
  }
  initialized = true;
  connect();
});

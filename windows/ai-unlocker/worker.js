"use strict";

const api = chrome;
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
  failed: "Не удалось открыть страницу через AI Unlocker. Обновите её и проверьте подключение.",
  bypass: "Эта страница открылась без AI Unlocker. Обновите её. Если включён VPN или другой прокси, проверьте его настройки.",
  vpn: "Трафик этой страницы идёт через ваш VPN. AI Unlocker не используется. Добавьте браузер в исключения VPN или отключите VPN и обновите страницу.",
  vpnProxy: "Трафик этой страницы идёт через ваш VPN, без AI Unlocker. Настройки прокси сохранены. Отключите VPN или проверьте прокси и обновите страницу.",
  refresh: "Маршрут изменился. Обновите страницу, чтобы использовать AI Unlocker.",
  setup: "Не удалось применить маршрут. Проверьте доступ расширения к сайтам и настройки прокси браузера."
};
const ports = new Map();
const evidence = new Map();
// A native CONNECT can belong to a preconnect or an optional asset. Only a
// browser-reported main-frame failure identifies a failed page and its tab.
const navigations = new Map();
const failures = new Map();
const waiting = new Map();
let serial = Promise.resolve();
let channel;
let sites = [];
let requested = { mode: "OFF", reason: "pending", port: 0 };
let state = { ...requested };
let pac = "";
let sequence = 0;
let initialized = false;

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
  // Remove only this extension's regular-profile layer, including one hidden
  // under a higher-priority policy. Never restore a snapshot over a user edit.
  pac = "";
  await setting("clear", { scope });
}

async function activate(next) {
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
  return failures.get(entry.tab) === entry.site.key ? "failed" : "";
}

function reasonText(reason, entry) {
  const product = entry && evidence.get(entry.tab)?.product;
  if (product && ["vpn", "vpnProxy"].includes(reason)) {
    return messages[reason].replace("ваш VPN", product);
  }
  return messages[reason] || "";
}

function popupState(tabId) {
  const affected = [...ports.values()].find(entry => ["vpn", "vpnProxy"].includes(pageReason(entry))) ||
    [...ports.values()].find(entry => pageReason(entry) === "bypass");
  const reason = state.reason === "ready" && failures.has(tabId) ? "failed" :
    affected ? pageReason(affected) : state.reason;
  return {
    mode: state.mode, text: reasonText(reason, affected), warning: warning(reason), unavailable: reason === "unavailable",
    services: sites.map(site => ({
      name: site.name, url: site.url, paidOnly: !site.free && state.mode !== "PAID",
      enabled: state.reason === "ready" && allowed(site, state.mode)
    }))
  };
}

function publish() {
  for (const [port, entry] of ports) {
    try {
      if (entry.popup) port.postMessage(popupState(entry.activeTab));
      else port.postMessage({ warning: reasonText(pageReason(entry), entry) });
    } catch {
      ports.delete(port); // Tab closed between the network event and delivery.
    }
  }
}

async function display() {
  publish();
  const view = popupState();
  await api.action.setTitle({ title: view.warning ? "AI Unlocker · " + view.text : "AI Unlocker" });
}

function enqueue(task) {
  serial = serial.then(task).catch(async () => {
    console.warn("AI Unlocker: route setup failed.");
    try { await release(); } catch { console.warn("AI Unlocker: could not clear the extension proxy."); }
    state = { ...requested, reason: "setup" };
    publish();
    await api.action.setTitle({ title: "AI Unlocker · " + messages.setup });
  });
}

async function apply(next) {
  requested = next;
  const changed = state.mode !== next.mode || state.port !== next.port || state.reason !== next.reason;
  if (!changed && state.reason !== "conflict") return;
  await release();
  evidence.clear();
  navigations.clear();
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
  if (msg.type === "settings") {
    // A user clicked Connect in the app. No URL from IPC and no tab access.
    api.tabs.create({ url: "chrome://extensions/" }).catch(() => {
      console.warn("AI Unlocker: open the extensions page using the address in the app.");
    });
    return;
  }
  if (validState(msg)) return enqueue(() => apply(msg));
  if (msg.type === "evidence") {
    const pending = waiting.get(msg.id);
    waiting.delete(msg.id);
    if (!pending || pending.site !== msg.site || pending !== evidence.get(pending.tab)) return;
    if (msg.vpn === true) {
      pending.reason = "vpn";
      // Native messages contain an optional product name, never raw interface text.
      if (typeof msg.product === "string" && /^[A-Za-z0-9][A-Za-z0-9 -]{0,30}$/.test(msg.product)) {
        pending.product = msg.product;
      }
    }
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
    // Popup senders have no tab. Only its active tab may own a page error.
    api.tabs.query({ active: true, currentWindow: true }).then(([tab]) => {
      if (!ports.has(port)) return;
      entry.activeTab = tab?.id;
      publish();
    }).catch(() => console.warn("AI Unlocker: active tab unavailable."));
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
function clearFailure(tabId) {
  if (failures.delete(tabId)) enqueue(display);
}

api.tabs.onRemoved.addListener(tabId => {
  navigations.delete(tabId);
  clearFailure(tabId);
});
api.tabs.onUpdated.addListener((tabId, change, tab) => {
  // Chromium also emits "loading" for its own error page, keeping the
  // failed URL. Clear only when leaving the site. Its own retries use onBeforeRequest.
  if (change.status === "loading" && failures.has(tabId) &&
      siteFor(tab?.url)?.key !== failures.get(tabId)) clearFailure(tabId);
});
api.webRequest.onBeforeRequest.addListener(details => {
  if (state.reason !== "ready" || details.tabId < 0 || details.incognito || details.type !== "main_frame") return;
  const site = siteFor(details.url);
  if (!site || !allowed(site, state.mode)) return;
  navigations.set(details.tabId, details.requestId);
  clearFailure(details.tabId);
}, pageFilter);
api.webRequest.onResponseStarted.addListener(details => {
  if (state.mode === "OFF" || details.tabId < 0 || details.incognito) return;
  const pending = navigations.get(details.tabId);
  if (pending !== undefined && pending !== details.requestId) return;
  navigations.delete(details.tabId);
  clearFailure(details.tabId);
  if (details.fromCache) return;
  const site = siteFor(details.url);
  if (!site || !allowed(site, state.mode)) return;
  const local = details.ip === "127.0.0.1" || details.ip === "::1" ||
    (details.proxyInfo?.host === "127.0.0.1" && details.proxyInfo?.port === state.port);
  const remote = !local && details.ip && /^[a-f0-9:.]{2,45}$/i.test(details.ip);
  const observation = { tab: details.tabId, site: site.key, reason: remote && state.reason === "ready" ? "bypass" : "" };
  evidence.set(details.tabId, observation);
  if (remote && channel) {
    const id = sequence = (sequence + 1) >>> 0;
    waiting.set(id, observation);
    if (waiting.size > 64) waiting.delete(waiting.keys().next().value);
    channel.postMessage({ op: "observe", id, site: site.key, ip: details.ip });
  }
  enqueue(display);
}, pageFilter);
api.webRequest.onErrorOccurred.addListener(details => {
  if (state.reason !== "ready" || details.tabId < 0 || details.incognito || details.type !== "main_frame" ||
      !navigations.has(details.tabId) || navigations.get(details.tabId) !== details.requestId) return;
  navigations.delete(details.tabId);
  const site = siteFor(details.url);
  if (!site || !allowed(site, state.mode)) return;
  if (/PROXY|TUNNEL|CONNECTION_REFUSED/.test(details.error || "")) {
    evidence.delete(details.tabId);
    failures.set(details.tabId, site.key);
    enqueue(display);
  }
}, pageFilter);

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
api.alarms.onAlarm.addListener(alarm => { if (alarm.name === reconnectAlarm) connect(); });
api.runtime.onStartup.addListener(connect);
api.runtime.onInstalled.addListener(connect);

enqueue(async () => {
  await release();
  // The manifest owns the static AI icon. Remove any label from older builds.
  await api.action.setBadgeText({ text: "" });
  sites = await (await fetch(api.runtime.getURL("sites.json"))).json();
  for (const entry of ports.values()) {
    if (!entry.popup) entry.site = sites.find(s => s.hosts[0] === entry.host);
  }
  initialized = true;
  connect();
});

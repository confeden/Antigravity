"use strict";

const api = chrome;
const nativeName = "eu.nova_app.ai_unlocker.web";
const scope = "regular_only";
const reconnectAlarm = "aiu-reconnect";
const reconnectDelays = [1, 5, 15];
let failedConnects = 0;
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
  unavailable: "Нет связи с приложением. В AI Unlocker откройте «Обзор» или «Интеграция» → «Браузеры» и нажмите «Починить связь» (если появляется UAC, снимите запуск от имени администратора).",
  failed: "Не удалось открыть страницу через AI Unlocker. Обновите её и проверьте подключение.",
  bypass: "Эта страница открылась без AI Unlocker. Обновите её. Если включён VPN или другой прокси, проверьте его настройки.",
  vpn: "Трафик этой страницы идёт через ваш VPN. AI Unlocker не используется. Добавьте браузер в исключения VPN или отключите VPN и обновите страницу.",
  vpnProxy: "Трафик этой страницы идёт через ваш VPN, без AI Unlocker. Настройки прокси сохранены. Отключите VPN или проверьте прокси и обновите страницу.",
  refresh: "Маршрут изменился. Обновите страницу, чтобы использовать AI Unlocker.",
  google: "Google запросил проверку на другом адресе. Нажмите значок AI, чтобы открыть проверку через PAID.",
  googleStart: "На время проверки через PAID пойдёт весь www.google.com в этом профиле, включая поиск. Срок — до 3 минут.",
  googleWait: "Подключаем проверку Google через PAID…",
  googleOn: "Проверка Google активна. Весь www.google.com, включая поиск, идёт через PAID до выхода со страницы или не дольше 3 минут.",
  googleError: "Не удалось подключить проверку Google. Повторите попытку в меню AI.",
  flowSetup: "Маршрут включён, но модуль Google Flow не запустился. Проверьте доступ расширения к flow.google.com и перезагрузите расширение.",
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
let pac = null;
let sequence = 0;
let initialized = false;
let google;
const flowPorts = new Set();
const flowScripts = [
  { id: "aiu-flow", js: ["flow.js"], world: "MAIN" },
  { id: "aiu-flow-lifetime", js: ["flow-lifetime.js"], world: "ISOLATED" }
].map(script => ({
  ...script, matches: ["https://flow.google.com/*"], runAt: "document_start",
  allFrames: true, persistAcrossSessions: false
}));
let flowEnabled = false;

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
  return pageSite(pageHost(url));
}

function pageSite(host) {
  return sites.find(s => s.hosts[0] === host || s.aliases?.includes(host));
}

// Keep only a yes/no verdict. Never store or relay the challenge URL or token.
function googlePage(url) {
  try {
    const page = new URL(url);
    if (page.origin !== "https://www.google.com" || page.username || page.password ||
        !["/sorry/", "/sorry/index"].includes(page.pathname)) return false;
    const targets = page.searchParams.getAll("continue");
    if (targets.length !== 1) return false;
    const target = new URL(targets[0]);
    return !target.username && !target.password && target.protocol === "https:" && !target.port &&
      ["gemini.google.com", "aistudio.google.com", "notebooklm.google.com", "notebook.google.com",
        "flow.google.com", "www.flowmusic.app", "flowmusic.app"].includes(target.hostname);
  } catch {
    return false;
  }
}

function hostsFor(groups, mode) {
  return groups.filter(s => allowed(s, mode)).flatMap(s => s.hosts);
}

function buildPac(groups, mode, port, check) {
  const hosts = hostsFor(groups, mode);
  const suffixes = groups.filter(s => allowed(s, mode)).flatMap(s => s.subdomains || []);
  if (!Number.isInteger(port) || port < 1024 || port > 65535 ||
      !hosts.length || hosts.some(h => !/^[a-z0-9.-]+$/.test(h)) ||
      suffixes.some(s => !hosts.includes(s)) ||
      (check && (mode !== "PAID" || !Number.isInteger(check.port) || check.port < 1024 ||
        check.port > 65535 || !Number.isSafeInteger(check.until)))) throw new Error("Invalid route");
  // Chromium sanitizes paths for HTTPS, but preserves non-default ports.
  // Never include a direct fallback for a matched destination.
  return "function FindProxyForURL(url,host){\n" +
    "host=host.toLowerCase().replace(/\\.$/,'');\n" +
    "if (!/^(https|wss):\\/\\/[^\\/:?#]+(:443)?([\\/?#]|$)/i.test(url)) return 'DIRECT';\n" +
    (check ? "if (host==='www.google.com' && /^https:/i.test(url) && Date.now()<" + check.until +
      ") return 'PROXY 127.0.0.1:" + check.port + "';\n" : "") +
    "var match=" + JSON.stringify(hosts) + ".indexOf(host)!==-1;\n" +
    (suffixes.length ?
      "if (!match && host.length<=253 && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$/.test(host))\n" +
      "  match=" + JSON.stringify(suffixes.map(s => "." + s)) +
      ".some(function(s){return host.slice(-s.length)===s;});\n" : "") +
    "return match?'PROXY 127.0.0.1:" + port + "':'DIRECT';\n}";
}

function setting(method, details) {
  return new Promise((resolve, reject) => {
    api.proxy.settings[method](details, result => {
      if (api.runtime.lastError) reject(new Error("Proxy setting unavailable"));
      else resolve(result);
    });
  });
}

function validPacUrl(url, port) {
  if (typeof url !== "string" || !/^http:\/\/127\.0\.0\.1:\d+\/pac\?v=[a-f0-9]{1,64}$/.test(url)) return false;
  return Number(url.slice(17, url.indexOf("/", 17))) === port;
}

function owns(value, expected) {
  if (!expected || value.levelOfControl !== "controlled_by_this_extension" || value.value?.mode !== "pac_script") return false;
  return expected.url
    ? value.value.pacScript?.url === expected.url
    : value.value.pacScript?.data === expected.data;
}

function available(value) {
  return value.levelOfControl === "controllable_by_this_extension" &&
    ["direct", "system"].includes(value.value?.mode);
}

async function setFlow(enabled) {
  flowEnabled = false;
  for (const port of flowPorts) port.disconnect();
  flowPorts.clear();
  try {
    if (enabled) {
      await api.scripting.registerContentScripts(flowScripts);
      flowEnabled = true;
    } else {
      const scripts = await api.scripting.getRegisteredContentScripts({ ids: flowScripts.map(s => s.id) });
      if (scripts.length) await api.scripting.unregisterContentScripts({ ids: scripts.map(s => s.id) });
    }
  } catch {
    // Flow compatibility is independent of the PAC for the other services.
    console.warn("AI Unlocker: could not update Google Flow integration.");
  }
}

async function release() {
  // Remove only this extension's regular-profile layer, including one hidden
  // under a higher-priority policy. Never restore a snapshot over a user edit.
  cancelGoogle();
  pac = null;
  try {
    await setting("clear", { scope });
  } finally {
    await setFlow(false);
  }
}

async function activate(next, replace = false) {
  const current = await setting("get", { incognito: false });
  if (replace ? !owns(current, pac) : !available(current)) return "conflict";
  let pacScript;
  let marker;
  if (next.pacUrl) {
    if (!validPacUrl(next.pacUrl, next.port)) throw new Error("Invalid PAC URL");
    pacScript = { url: next.pacUrl, mandatory: true };
    marker = { url: next.pacUrl };
  } else {
    const script = buildPac(sites, next.mode, next.port, google?.port ? google : undefined);
    pacScript = { data: script, mandatory: true };
    marker = { data: script };
  }
  await setting("set", { scope, value: { mode: "pac_script", pacScript } });
  pac = marker;
  if (!owns(await setting("get", { incognito: false }), pac)) {
    await release();
    return "conflict";
  }
}

function googleTab(tab) {
  return state.mode === "PAID" && state.reason === "ready" && state.googleCheck === true &&
    [...ports.values()].find(p => p.check && p.tab === tab);
}

function cancelGoogle(notify = true) {
  if (!google) return;
  const { id } = google;
  google = undefined;
  if (notify && channel) {
    try {
      channel.postMessage({ op: "google", id, port: state.port, enable: false });
    } catch {
      // Disconnection also drops the native listener. Always restore the PAC.
      console.warn("AI Unlocker: Google check channel closed.");
    }
  }
}

async function replaceGooglePac() {
  // Replace our PAC in place. Clearing it first would briefly expose all AI tabs.
  const reason = await activate(state, true);
  if (reason) {
    await release();
    state = { ...state, reason };
  }
  await display();
}

async function stopGoogle(notify = true) {
  if (!google) return;
  const active = google.port;
  cancelGoogle(notify);
  if (active && !state.pacUrl) await replaceGooglePac();
  else await display();
}

async function startGoogle(tab) {
  const page = googleTab(tab);
  if (!page || google || !channel) return;
  page.checkError = false;
  const id = sequence = (sequence + 1) >>> 0;
  google = { id, tab, port: 0, until: Date.now() + 180000 };
  channel.postMessage({ op: "google", id, port: state.port, enable: true });
  await display();
}

async function googleReply(msg) {
  if (!google || msg.id !== google.id || msg.route !== state.port || !Number.isInteger(msg.port)) return;
  const page = googleTab(google.tab);
  if (msg.port === 0) {
    if (page && !google.port) page.checkError = true;
    return stopGoogle(false);
  }
  if (google.port) return;
  if (!page || msg.port < 1024 || msg.port > 65535 || msg.port === state.port) return stopGoogle();
  if (msg.pacUrl !== undefined) {
    if (!validPacUrl(msg.pacUrl, state.port)) return stopGoogle();
    state = { ...state, pacUrl: msg.pacUrl };
  }
  google.port = msg.port;
  await replaceGooglePac();
  if (google && (!googleTab(google.tab) || Date.now() >= google.until)) return stopGoogle();
  if (google) {
    try {
      await api.tabs.reload(google.tab, { bypassCache: true });
    } catch {
      page.checkError = true;
      await stopGoogle();
    }
  }
}

function warning(reason) {
  return !["pending", "off", "ready"].includes(reason);
}

function pageReason(entry) {
  if (entry.check && googleTab(entry.tab)) {
    if (google) return google.port ? "googleOn" : "googleWait";
    return entry.checkError ? "googleError" : "google";
  }
  if (!entry.site || !allowed(entry.site, state.mode)) return "";
  const result = evidence.get(entry.tab);
  if (result?.site === entry.site.key && result.reason === "vpn") {
    return ["conflict", "system"].includes(state.reason) ? "vpnProxy" : "vpn";
  }
  if (warning(state.reason)) return state.reason;
  if (state.reason !== "ready") return "";
  if (entry.site.key === "flow" && !flowEnabled) return "flowSetup";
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
  const check = googleTab(tabId);
  const reason = google ? (google.port ? "googleOn" : "googleWait") :
    check ? (check.checkError ? "googleError" : "googleStart") :
    state.reason === "ready" && failures.has(tabId) ? "failed" :
    affected ? pageReason(affected) :
    state.mode === "PAID" && state.reason === "ready" && !flowEnabled ? "flowSetup" : state.reason;
  return {
    mode: state.mode, text: reasonText(reason, affected), warning: warning(reason), unavailable: reason === "unavailable",
    google: google ? "stop" : check ? "start" : "",
    services: sites.map(site => ({
      key: site.key, name: site.name, url: site.url, paidOnly: !site.free && state.mode !== "PAID",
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
  const nextPacUrl = next.pacUrl || "";
  const statePacUrl = state.pacUrl || "";
  const changed = state.mode !== next.mode || state.port !== next.port ||
    state.reason !== next.reason || statePacUrl !== nextPacUrl;
  if (!changed && state.reason !== "conflict") return;
  // In-place PAC refresh (Nova PAC update or switching between composed URL
  // and standalone script) avoids briefly exposing active AI tabs.
  if (state.reason === "ready" && next.reason === "ready" &&
      state.mode === next.mode && state.port === next.port && statePacUrl !== nextPacUrl) {
    const conflict = await activate(next, true);
    if (conflict) {
      await release();
      state = { ...next, reason: conflict };
    } else {
      state = { ...next, reason: "ready" };
    }
    await display();
    return;
  }
  await release();
  evidence.clear();
  navigations.clear();
  failures.clear();
  waiting.clear();
  let reason = next.reason;
  if (reason === "ready") {
    reason = await activate(next) || "ready";
    if (reason === "ready") {
      if (next.mode === "PAID") await setFlow(true);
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
    (msg.reason === "ready" ? Number.isInteger(msg.port) && msg.port >= 1024 && msg.port <= 65535 : msg.port === 0) &&
    (msg.pacUrl === undefined || msg.pacUrl === null || (msg.reason === "ready" && validPacUrl(msg.pacUrl, msg.port)));
}

function onNative(msg) {
  if (msg.type === "google") return enqueue(() => googleReply(msg));
  if (msg.type === "settings") {
    // A user clicked Connect in the app. No URL from IPC and no tab access.
    api.tabs.create({ url: "chrome://extensions/" }).catch(() => {
      console.warn("AI Unlocker: open the extensions page using the address in the app.");
    });
    return;
  }
  if (validState(msg)) {
    failedConnects = 0;
    return enqueue(() => apply(msg));
  }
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
  const delay = reconnectDelays[failedConnects];
  failedConnects += 1;
  if (delay !== undefined) {
    api.alarms.create(reconnectAlarm, { delayInMinutes: delay });
  }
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
    const extVersion = api.runtime.getManifest?.()?.version;
    active.postMessage(
      typeof extVersion === "string" && extVersion
        ? { op: "watch", version: 1, extVersion }
        : { op: "watch", version: 1 }
    );
  } catch {
    disconnected();
  }
}

api.runtime.onConnect.addListener(port => {
  const sender = port.sender;
  if (sender?.id !== api.runtime.id || sender.tab?.incognito) return port.disconnect();
  if (port.name === "flow") {
    if (!flowEnabled || !sender.tab || pageHost(sender.url) !== "flow.google.com") return port.disconnect();
    flowPorts.add(port);
    port.onDisconnect.addListener(() => flowPorts.delete(port));
    return;
  }
  const popup = port.name === "popup" && sender.url === api.runtime.getURL("popup.html");
  if (!popup && (port.name !== "page" || sender.frameId !== 0 || !sender.tab)) return port.disconnect();
  const host = popup ? undefined : pageHost(sender.url);
  const entry = { popup, tab: sender.tab?.id, site: pageSite(host), host,
    check: host === "www.google.com" && googlePage(sender.url) };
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
    port.onMessage.addListener(msg => {
      if (msg.op === "retry") {
        failedConnects = 0;
        connect();
      }
      if (msg.op === "googleStart") enqueue(async () => {
        const [active] = await api.tabs.query({ active: true, currentWindow: true });
        if (ports.has(port) && active?.id === entry.activeTab) await startGoogle(entry.activeTab);
      });
      if (msg.op === "googleStop") enqueue(() => stopGoogle());
    });
    failedConnects = 0;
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
  if (google?.tab === tabId) enqueue(() => stopGoogle());
  navigations.delete(tabId);
  clearFailure(tabId);
});
api.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.status === "complete" && google?.tab === tabId && !googleTab(tabId)) {
    enqueue(() => stopGoogle());
  }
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
api.runtime.onStartup.addListener(() => { failedConnects = 0; connect(); });
api.runtime.onInstalled.addListener(() => { failedConnects = 0; connect(); });

enqueue(async () => {
  await release();
  // The manifest owns the static AI icon. Remove any label from older builds.
  await api.action.setBadgeText({ text: "" });
  sites = await (await fetch(api.runtime.getURL("sites.json"))).json();
  for (const entry of ports.values()) {
    if (!entry.popup) entry.site = pageSite(entry.host);
  }
  initialized = true;
  connect();
});

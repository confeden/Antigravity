"use strict";

// Only tabs opened via our own extension page own the route. No URL access,
// cookies, browsing history, webRequest permissions or injected scripts.
const hostName = "eu.nova_app.ai_unlocker.gemini";
const startPage = chrome.runtime.getURL("open.html");
const scope = "regular_only";
const conflict = "В Chrome уже настроен прокси или действует политика. Сохранены ваши настройки. Используйте отдельное окно Gemini (AI Unlocker).";
const unavailable = "Нет связи с AI Unlocker. На вкладке «Интеграция» повторно подготовьте расширение для Chrome.";
const tabs = new Set();
let session = null;
let pending = Promise.resolve();

function serial(task) {
  const operation = pending.then(task);
  pending = operation.catch(() => badge("!", "Не удалось изменить маршрут. Проверьте настройки прокси Chrome."));
  return operation;
}

function setting(method, details) {
  return new Promise((resolve, reject) => {
    chrome.proxy.settings[method](details, result => {
      if (chrome.runtime.lastError) reject(new Error(conflict));
      else resolve(result);
    });
  });
}

// Chrome can clip even four characters in the native badge. Fit the actual
// ink bounds to the action icon and rasterize separately at each scale.
function toolbarIcon(mode) {
  const label = mode || "AI";
  const color = { PAID: "#164bb5", FREE: "#00694a", AI: "#233654" }[label];
  const images = {};
  for (const size of [16, 20, 24, 28, 32, 40, 48, 64]) {
    const ctx = new OffscreenCanvas(size, size).getContext("2d");
    if (!ctx) throw new Error("Missing canvas context");
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.roundRect(0, 0, size, size, size / 5);
    ctx.fill();
    ctx.font = "800 64px sans-serif";
    ctx.fillStyle = "#fff";
    const m = ctx.measureText(label);
    const inkWidth = m.actualBoundingBoxLeft + m.actualBoundingBoxRight;
    const inkHeight = m.actualBoundingBoxAscent + m.actualBoundingBoxDescent;
    if (!(inkWidth > 0 && inkHeight > 0)) throw new Error("Missing font metrics");
    const width = size * (mode ? 0.88 : 0.70);
    const height = size * (mode ? 0.50 : 0.57);
    ctx.translate((size - width) / 2, (size - height) / 2);
    ctx.scale(width / inkWidth, height / inkHeight);
    ctx.fillText(label, m.actualBoundingBoxLeft, m.actualBoundingBoxAscent);
    images[size] = ctx.getImageData(0, 0, size, size);
  }
  return images;
}

async function badge(text = "", title = "AI Unlocker · Открыть Gemini") {
  const error = text === "!";
  let overlay = error ? "!" : "";
  try {
    await chrome.action.setIcon({ imageData: toolbarIcon(error ? "" : text) });
  } catch {
    // A missing graphics context must not prevent opening or closing a route.
    console.warn("AI Unlocker: toolbar icon unavailable, using a short badge.");
    overlay = text.slice(0, 1);
  }
  await Promise.all([
    chrome.action.setBadgeBackgroundColor({ color: error ? "#AE3326" : text === "FREE" ? "#00694a" : "#164bb5" }),
    chrome.action.setBadgeText({ text: overlay }),
    chrome.action.setTitle({ title })
  ]);
}

function buildPac(response) {
  const { port, route, hosts } = response;
  if (!Number.isInteger(port) || port < 1024 || port > 65535 ||
      !["FREE", "PAID"].includes(route) || !Array.isArray(hosts) || !hosts.length ||
      !hosts.includes("gemini.google.com") || hosts.length > 32 ||
      hosts.some(h => typeof h !== "string" || !/^[a-z0-9.-]+$/.test(h))) {
    throw new Error(unavailable);
  }
  // The host checks the same exact destinations and allows CONNECT:443 only.
  // Never supply a direct fallback for a matched destination.
  return "function FindProxyForURL(url, host) {\n" +
    "  host = host.toLowerCase().replace(/\\.$/, '');\n" +
    "  return " + JSON.stringify(hosts) + ".indexOf(host) >= 0" +
    " ? 'PROXY 127.0.0.1:" + port + "' : 'DIRECT';\n}";
}

function owns(value, current) {
  return value.levelOfControl === "controlled_by_this_extension" &&
    value.value?.mode === "pac_script" && value.value.pacScript?.data === current.pac;
}

async function stop(reason = "") {
  const old = session;
  session = null;
  tabs.clear();
  try {
    // ChromeSetting.clear removes only this extension's layer, even when a
    // policy or another extension has taken precedence since activation.
    await setting("clear", { scope });
  } finally {
    if (old) old.port.disconnect();
  }
  if (reason) await badge("!", reason);
  else await badge();
}

function handshake(current, system) {
  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("AI Unlocker не ответил вовремя.")), 30000);
    current.port.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      clearTimeout(timeout);
      current.closed = true;
      reject(new Error(unavailable));
      serial(async () => {
        if (session === current) await stop("Связь с AI Unlocker потеряна. Маршрут отключён.");
      });
    });
    current.port.onMessage.addListener(reply => {
      clearTimeout(timeout);
      if (reply?.error) reject(new Error(reply.error));
      else resolve(reply);
    });
    current.port.postMessage({ op: "open", system });
  });
}

async function open(id) {
  try {
    if (!session) {
      const previous = await setting("get", { incognito: false });
      if (previous.levelOfControl !== "controllable_by_this_extension" ||
          !["direct", "system"].includes(previous.value?.mode)) {
        throw new Error(conflict);
      }
      const current = { port: chrome.runtime.connectNative(hostName), closed: false };
      session = current;
      const reply = await handshake(current, previous.value.mode === "system");
      current.pac = buildPac(reply);
      current.route = reply.route;
      // The user may have closed the launch page or changed proxy while the
      // native host was checking the licence. Do not claim a changed setting.
      await chrome.tabs.get(id);
      const now = await setting("get", { incognito: false });
      if (current.closed || now.levelOfControl !== previous.levelOfControl ||
          now.value?.mode !== previous.value.mode) throw new Error(conflict);
      await setting("set", {
        scope, value: { mode: "pac_script", pacScript: { data: current.pac, mandatory: true } }
      });
    }
    const latest = await setting("get", { incognito: false });
    if (session.closed || !owns(latest, session)) throw new Error(conflict);
    await chrome.tabs.get(id);
    await badge(session.route, "AI Unlocker · " + session.route + " · Gemini\nДля отключения закройте вкладки, открытые через значок.");
    tabs.add(id);
    return { ready: true };
  } catch (error) {
    if (session && !tabs.size) await stop();
    return { error: error.message || unavailable };
  }
}

chrome.action.onClicked.addListener(tab => {
  if (!tab.incognito) chrome.tabs.create({ url: startPage, windowId: tab.windowId });
});

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (sender.id !== chrome.runtime.id || sender.url !== startPage || sender.tab?.incognito ||
      !Number.isInteger(sender.tab?.id) || message?.op !== "open") return false;
  serial(() => open(sender.tab.id)).then(respond, () => respond({ error: unavailable }));
  return true;
});

chrome.tabs.onRemoved.addListener(id => serial(async () => {
  if (tabs.delete(id) && tabs.size === 0) await stop();
}));

chrome.tabs.onReplaced.addListener((added, removed) => serial(async () => {
  if (tabs.delete(removed)) tabs.add(added);
}));

chrome.proxy.settings.onChange.addListener(() => serial(async () => {
  if (session && !owns(await setting("get", { incognito: false }), session)) await stop(conflict);
}));

chrome.proxy.onProxyError.addListener(error => {
  if (error.fatal) serial(async () => {
    if (session) await stop("Ошибка прокси Chrome. Откройте Gemini заново.");
  });
});

// No native port survives a browser restart. Clear an abandoned configuration
// on every fresh worker, including a crash, update or browser session restore.
serial(async () => {
  const previous = await setting("get", { incognito: false });
  if (previous.levelOfControl === "controlled_by_this_extension") await stop();
  else await badge();
});
chrome.runtime.onStartup.addListener(() => serial(async () => {
  if (!session) await stop();
}));

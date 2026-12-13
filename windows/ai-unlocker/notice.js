"use strict";

// An isolated, top-frame-only notice. Never read or send page content.
(() => {
  const api = typeof browser !== "undefined" ? browser : chrome;
  let notice = null;
  let dismissed = "";
  let latest = "";
  let port;
  let retry;
  function show(text) {
    if (text === latest && notice?.isConnected) return;
    latest = text;
    if (!text) dismissed = "";
    if (!document.documentElement) return;
    if (notice) notice.remove();
    notice = null;
    if (!text || dismissed === text) return;
    notice = document.createElement("div");
    notice.style.cssText = "all:initial!important;position:fixed!important;z-index:2147483647!important;top:14px!important;right:14px!important;max-width:calc(100vw - 28px)!important";
    const shadow = notice.attachShadow({ mode: "closed" });
    const panel = document.createElement("aside");
    panel.setAttribute("role", "status");
    panel.lang = "ru";
    panel.dir = "ltr";
    panel.style.cssText = "box-sizing:border-box;position:relative;width:370px;max-width:calc(100vw - 28px);padding:15px 40px 15px 17px;border-radius:13px;border:1px solid #e8ba79;background:#fffaed;color:#422d15;font:14px/1.45 Segoe UI,sans-serif;box-shadow:0 6px 25px #0e19232b";
    const title = document.createElement("strong");
    title.textContent = "AI Unlocker";
    title.style.cssText = "display:block;font-weight:650;margin-bottom:4px";
    const close = document.createElement("button");
    close.textContent = "×";
    close.setAttribute("aria-label", "Закрыть уведомление AI Unlocker");
    close.style.cssText = "position:absolute;top:7px;right:7px;font:22px/28px sans-serif;color:#65421c;background:transparent;border:0;border-radius:6px;cursor:pointer;width:30px";
    close.addEventListener("click", () => {
      dismissed = text;
      notice.remove();
      notice = null;
    });
    panel.append(title, document.createTextNode(text), close);
    shadow.append(panel);
    document.documentElement.append(notice);
  }
  function connect() {
    if (port || !api.runtime.id) return;
    port = api.runtime.connect({ name: "page" });
    port.onMessage.addListener(msg => show(msg.warning || ""));
    port.onDisconnect.addListener(() => {
      void api.runtime.lastError;
      port = null;
      show("");
      if (api.runtime.id) retry = setTimeout(connect, 1500);
    });
  }
  document.addEventListener("DOMContentLoaded", () => show(latest), { once: true });
  addEventListener("pageshow", connect);
  addEventListener("pagehide", () => {
    clearTimeout(retry);
    if (port) port.disconnect();
    port = null;
    show("");
  });
  connect();
})();

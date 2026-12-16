// An isolated port per matching frame also revokes already-injected scripts.
// The page can only opt out. No page data crosses this channel.
(() => {
  "use strict";
  const stop = () => document.dispatchEvent(new Event("aiu-flow-stop"));
  const port = chrome.runtime.connect({ name: "flow" });
  port.onDisconnect.addListener(() => {
    void chrome.runtime.lastError;
    stop();
  });
  window.addEventListener("pagehide", () => port.disconnect(), { once: true });
})();

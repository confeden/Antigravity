"use strict";

const api = chrome;
const port = api.runtime.connect({ name: "popup" });
port.onMessage.addListener(state => {
  document.body.dataset.mode = state.mode;
  document.body.dataset.warning = String(!!state.warning);
  document.getElementById("mode").textContent = state.mode === "OFF" ? "Выкл." : state.mode;
  document.getElementById("status").textContent = state.text;
  const services = document.getElementById("services");
  services.replaceChildren();
  if (state.google) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    const start = state.google === "start";
    button.textContent = start ? "Проверка через PAID" : "Завершить проверку Google";
    button.addEventListener("click", () => port.postMessage({ op: start ? "googleStart" : "googleStop" }));
    item.append(button);
    services.append(item);
  }
  for (const site of state.services) {
    const item = document.createElement("li");
    const label = document.createElement(site.enabled ? "a" : "span");
    label.textContent = site.name;
    if (site.enabled) {
      label.href = site.url;
      label.target = "_blank";
      label.rel = "noopener noreferrer";
      const arrow = document.createElement("span");
      arrow.textContent = "↗";
      arrow.setAttribute("aria-hidden", "true");
      label.append(arrow);
    }
    item.append(label);
    if (!site.enabled) {
      const note = document.createElement("small");
      note.textContent = site.paidOnly ? "Только PAID" : "Нет маршрута";
      item.append(note);
    }
    services.append(item);
  }
  if (state.unavailable) {
    const retry = document.createElement("button");
    retry.textContent = "Подключиться снова";
    retry.addEventListener("click", () => port.postMessage({ op: "retry" }));
    const item = document.createElement("li");
    item.append(retry);
    services.append(item);
  }
});
port.onDisconnect.addListener(() => {
  document.body.dataset.warning = "true";
  document.getElementById("status").textContent = "Расширение обновилось. Откройте его ещё раз.";
});

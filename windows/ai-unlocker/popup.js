"use strict";

const api = chrome;
const svgNs = "http://www.w3.org/2000/svg";
const port = api.runtime.connect({ name: "popup" });

function iconFor(key) {
  const svg = document.createElementNS(svgNs, "svg");
  svg.setAttribute("class", "svc-icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(svgNs, "use");
  use.setAttribute("href", "#ic-" + key);
  svg.append(use);
  return svg;
}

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
    const main = document.createElement("span");
    main.className = site.enabled ? "svc-main" : "svc-main svc-off";
    const name = document.createElement("span");
    name.textContent = site.name;
    main.append(iconFor(site.key), name);
    if (site.enabled) {
      const label = document.createElement("a");
      label.href = site.url;
      label.target = "_blank";
      label.rel = "noopener noreferrer";
      const arrow = document.createElement("span");
      arrow.textContent = "↗";
      arrow.setAttribute("aria-hidden", "true");
      label.append(main, arrow);
      item.append(label);
    } else {
      const note = document.createElement("small");
      note.textContent = site.paidOnly ? "Только PAID" : "Нет маршрута";
      item.append(main, note);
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

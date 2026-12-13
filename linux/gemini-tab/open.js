"use strict";

const retry = document.querySelector("button");
retry.addEventListener("click", () => location.reload());

async function openGemini() {
  try {
    const reply = await chrome.runtime.sendMessage({ op: "open" });
    if (reply?.ready === true) {
      location.replace("https://gemini.google.com/app");
      return;
    }
    document.querySelector("p").textContent = reply?.error || "Проверьте установку AI Unlocker.";
  } catch {
    document.querySelector("p").textContent = "Обновите расширение на странице chrome://extensions и повторите попытку.";
  }
  document.querySelector("h1").textContent = "Не удалось подключить Gemini";
  retry.hidden = false;
}

openGemini();

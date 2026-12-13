// Opt-in Windows live test. Use a test Windows account with both licences,
// no other connected extension profiles, Node and selenium-webdriver.
// node tests/windows_web_firefox_smoke.mjs <path-to-unlocker.exe> <path-to-geckodriver.exe>
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const [binary, gecko] = process.argv.slice(2);
assert.equal(process.platform, "win32");
assert.ok(binary && gecko, "Specify a test executable and geckodriver");
const require = createRequire(import.meta.url);
const { Builder, By, until } = require("selenium-webdriver");
const firefox = require("selenium-webdriver/firefox");
const exe = resolve(binary);
const options = { encoding: "utf8", windowsHide: true, timeout: 60000 };
const cli = (...args) => execFileSync(exe, ["--browser-web", ...args], options).trim();

// Firefox does not expose Chromium's response.serverAddr(). Observe only
// loopback sockets belonging to the dedicated test binary. Never log URLs.
function connections() {
  const command = [
    "$ErrorActionPreference = 'Stop'",
    "$ids = @(Get-Process | Where-Object Path -eq $env:AIU_TEST_EXE | ForEach-Object { $_.Id })",
    "$rows = @(Get-NetTCPConnection -LocalAddress '127.0.0.1' | Where-Object { $ids -contains $_.OwningProcess })",
    "[pscustomobject]@{ hosts=$ids.Count; listeners=@($rows | Where-Object State -eq 'Listen').Count;" +
      " active=@($rows | Where-Object State -eq 'Established').Count } | ConvertTo-Json -Compress"
  ].join("\n");
  return JSON.parse(execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", command],
    { ...options, env: { ...process.env, AIU_TEST_EXE: exe } }));
}

async function waitForSockets(enabled) {
  const limit = Date.now() + 20000;
  let state;
  do {
    state = connections();
    if (state.hosts === 1 && state.listeners === Number(enabled) && state.active === 0) return;
    await delay(400);
  } while (Date.now() < limit);
  assert.fail("Unexpected native host state " + JSON.stringify(state));
}

assert.equal(cli("--status"), "OFF", "Do not replace an active browser route");
assert.equal(connections().hosts, 0, "Close any other instance of the test executable");
const dir = cli("--prepare", "firefox");
const service = new firefox.ServiceBuilder(resolve(gecko));
const browser = new firefox.Options()
  .setBinary(join(process.env.ProgramFiles, "Mozilla Firefox", "firefox.exe"))
  .addArguments("-headless", "-no-remote")
  .setPreference("browser.shell.checkDefaultBrowser", false)
  .setPreference("browser.startup.page", 0);
const driver = await new Builder().forBrowser("firefox")
  .setFirefoxOptions(browser).setFirefoxService(service).build();
let switched = false;
try {
  await driver.manage().setTimeouts({ pageLoad: 35000 });
  assert.equal(await driver.installAddon(dir, true), "web@ai-unlocker.nova-app.eu");
  await waitForSockets(false);
  for (const mode of ["FREE", "PAID"]) {
    switched = true;
    assert.equal(cli("--" + mode.toLowerCase()), mode);
    await waitForSockets(true);
    await driver.get("https://gemini.google.com/app");
    const field = By.css('[contenteditable="true"][role="textbox"], rich-textarea [contenteditable="true"], textarea');
    await driver.wait(until.elementLocated(field), 15000);
    const state = connections();
    assert.equal(state.hosts, 1);
    assert.ok(state.active > 0, "Expected a live Gemini tunnel");
    console.log(mode, "Gemini input present, native connections", state.active);
    await driver.get("about:blank");
  }
  assert.equal(cli("--off"), "OFF");
  switched = false;
  await waitForSockets(false);
  console.log("OFF, native transport idle");
} finally {
  try {
    if (switched) cli("--off");
  } finally {
    await driver.quit();
  }
}

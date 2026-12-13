"""Opt-in Linux Gemini Web smoke test, called by the ignored gemini_guest_answer test.

AIU_TEST_GUEST_PYTHON points to a Python venv with Playwright. Set
AIU_TEST_WSL_HELPER to the Windows test exe to exercise the WSL HAPP route
or AIU_TEST_WSL_FREE to the executable for the Windows FREE licence route.
AIU_TEST_GUEST_ASSETS=1 checks icons and images instead of sending a prompt.
Only that mode accepts AIU_TEST_GUEST_SCREENSHOT as a local output path.
No account, existing browser context, stored state or tracing is used.
"""
import os
import re
import sys
import time
from collections import Counter
from urllib.parse import urlsplit

from playwright.sync_api import Error, TimeoutError, sync_playwright


def observe_assets(page):
    assets = Counter()

    def observe(request, status):
        if request.resource_type not in ("font", "stylesheet", "image"):
            return
        host = urlsplit(request.url).hostname or ""
        if host.endswith((".google.com", ".gstatic.com", ".googleapis.com", ".googleusercontent.com")):
            assets[(request.resource_type, host, status)] += 1

    page.on("requestfailed", lambda req: observe(req, req.failure or "failed"))
    page.on("response", lambda res: observe(res.request, str(res.status)))
    return assets


def check_assets(page, assets):
    page.wait_for_timeout(4500)
    fonts = page.evaluate("""
      async () => {
        await document.fonts.ready;
        const symbols = [...document.fonts].filter(f => /symbol|icon/i.test(f.family));
        const loaded = [...new Set(symbols.filter(f => f.status === 'loaded').map(f => f.family))];
        // Gemini also renders ligatures via CSS content on empty elements.
        const icons = [...document.querySelectorAll('body *')].filter(el => {
          if (!el.getBoundingClientRect().width || el.querySelector('svg')) return false;
          if (!el.childElementCount && el.textContent.trim() &&
              /symbol|icon/i.test(getComputedStyle(el).fontFamily)) return true;
          return ['::before', '::after'].some(pseudo => {
            const style = getComputedStyle(el, pseudo);
            return /symbol|icon/i.test(style.fontFamily) &&
              !['none', 'normal', '""'].includes(style.content);
          });
        });
        return {
          loaded, visible: icons.length,
          overflowing: icons.filter(el => el.scrollWidth > el.clientWidth + 3).length,
          brokenImages: [...document.images].filter(el => el.getBoundingClientRect().width &&
              el.src && el.complete && !el.naturalWidth).length
        }
      }
    """)
    if path := os.environ.get("AIU_TEST_GUEST_SCREENSHOT"):
        page.screenshot(path=path, timeout=10000)
    for item, count in sorted(assets.items()):
        print("Asset", *item, count)
    print("Guest symbols", fonts)
    return (assets[("font", "fonts.gstatic.com", "200")] > 0
            and not any(kind == "font" and host == "fonts.gstatic.com" and status != "200"
                        for kind, host, status in assets)
            and "Google Symbols" in fonts["loaded"] and fonts["visible"] > 0
            and fonts["overflowing"] == 0 and fonts["brokenImages"] == 0)


def ask(page):
    assets = observe_assets(page) if os.environ.get("AIU_TEST_GUEST_ASSETS") == "1" else None
    page.goto("https://gemini.google.com/app", wait_until="domcontentloaded", timeout=35000)
    editor = page.locator('rich-textarea [contenteditable="true"]:visible, '
                          '[role="textbox"][contenteditable="true"]:visible').first
    try:
        editor.wait_for(timeout=20000)
    except TimeoutError:
        print("Guest editor unavailable. No question sent.")
        return False
    if assets is not None:
        return check_assets(page, assets)
    editor.fill("What is 29 times 13? Reply with the number only.", timeout=4000)
    editor.press("Enter", timeout=4000)
    print("Guest question submitted.", flush=True)
    answers = page.locator("model-response:visible, .model-response-text:visible, "
                           "message-content:visible")
    until = time.monotonic() + 40
    while time.monotonic() < until:
        # Only report expected outcomes, never the contents of the page.
        text = page.locator("body").inner_text(timeout=3000)
        if "(1060)" in text:
            print("Guest region error 1060.")
            return False
        if any(re.search(r"(?m)^\s*377[.!]?\s*$", answer)
               for answer in answers.all_inner_texts()):
            print("Guest model answer: 377")
            return True
        page.wait_for_timeout(500)
    print("No matching guest answer before timeout.")
    return False


def main():
    chrome, proxy = sys.argv[1:]
    if not re.fullmatch(r"http://127\.0\.0\.1:\d+", proxy):
        raise ValueError("expected local proxy")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=chrome, headless=True, chromium_sandbox=True, timeout=10000,
            proxy={"server": proxy},
            args=["--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"],
        )
        try:
            return ask(browser.new_page(locale="en-US"))
        finally:
            browser.close()


if __name__ == "__main__":
    try:
        sys.exit(0 if main() else 1)
    except Error as error:
        print("Guest browser error:", type(error).__name__)
        sys.exit(2)

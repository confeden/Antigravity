"""Opt-in Linux Gemini Web smoke test, called by the ignored gemini_guest_answer test.

AIU_TEST_GUEST_PYTHON points to a Python venv with Playwright. Set
AIU_TEST_WSL_HELPER to the Windows test exe to exercise the WSL HAPP route
or AIU_TEST_WSL_FREE to the executable for the Windows FREE licence route.
No account, existing browser context, stored state or tracing is used.
"""
import re
import sys
import time

from playwright.sync_api import Error, TimeoutError, sync_playwright


def ask(page):
    page.goto("https://gemini.google.com/app", wait_until="domcontentloaded", timeout=35000)
    editor = page.locator('rich-textarea [contenteditable="true"]:visible, '
                          '[role="textbox"][contenteditable="true"]:visible').first
    try:
        editor.wait_for(timeout=20000)
    except TimeoutError:
        print("Guest editor unavailable. No question sent.")
        return False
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

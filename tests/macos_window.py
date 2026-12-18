"""Verify real GUI frames on a disposable macOS runner, optionally after handoff."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def handoff(exe, staging, bundle):
    # Stand in for the GUI parent. The real helper must wait until we exit.
    helper = subprocess.Popen([exe, "--finish-app-update", str(os.getpid()), staging, bundle],
                              stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    if helper.poll() is not None or not Path(staging).is_dir():
        raise SystemExit("Update helper did not wait for the parent")


def check_window(exe, *update):
    record = Path(os.environ["XDG_DATA_HOME"]) / "agunlocker" / "renderer.txt"
    command = [sys.executable, "-I", __file__, "--parent", exe, *update] if update else [exe]
    with subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=None if update else subprocess.DEVNULL) as app:
        try:
            if update and app.wait(timeout=10) != 0:
                raise SystemExit("Could not hand off the staged update")
            for _ in range(600):
                if not update and app.poll() is not None:
                    raise SystemExit(f"Window exited during startup ({app.returncode})")
                # The fourth UI pass confirms the renderer. A live process or
                # a fallback to the terminal is insufficient.
                if record.is_file() and record.read_text().startswith("ok "):
                    if not update or not Path(update[0]).exists():
                        os.killpg(app.pid, 0)
                        print("GUI frame check:", record.read_text().strip(),
                              "after update handoff" if update else "on initial install")
                        return
                time.sleep(0.1)
            raise SystemExit("No confirmed GUI frames within 60 seconds")
        finally:
            # Only this test's new session, including the restarted window.
            try:
                os.killpg(app.pid, signal.SIGTERM)
                app.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(app.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass  # The entire group already exited.


if sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") != "true":
    raise SystemExit("Requires a disposable macOS runner")
if sys.argv[1] == "--parent":
    handoff(*sys.argv[2:])
else:
    check_window(*sys.argv[1:])

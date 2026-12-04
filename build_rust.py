import argparse
import concurrent.futures
import hashlib
import json
import os
import plistlib
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

BELOW_NORMAL_FLAGS = getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0) if os.name == "nt" else 0
DNS_AI_ENDPOINTS_URL = "https://raw.githubusercontent.com/confeden/DNS-AI/refs/heads/main/endpoints.json"
_PRINT_LOCK = threading.Lock()


def _log(message="", log_list=None):
    if log_list is not None:
        log_list.append(message)
        return
    with _PRINT_LOCK:
        print(message, flush=True)


def read_builtin_dns_ai(resolvers_path="src/resolvers.rs"):
    with open(resolvers_path, "r", encoding="utf-8") as f:
        src = f.read()
    m_serial = re.search(r"const\s+DNS_AI_BUILTIN_SERIAL\s*:\s*u64\s*=\s*(\d+)\s*;", src)
    if not m_serial:
        raise RuntimeError(f"DNS_AI_BUILTIN_SERIAL не найден в {resolvers_path}")
    m_addrs = re.search(
        r"pub\s+static\s+DNS_AI\s*:.*?addrs\s*:\s*&\[(.*?)\]",
        src,
        flags=re.DOTALL,
    )
    if not m_addrs:
        raise RuntimeError(f"DNS_AI.addrs не найден в {resolvers_path}")
    addrs = re.findall(r'"([^"]+)"', m_addrs.group(1))
    return int(m_serial.group(1)), addrs


def check_dns_ai_endpoints(resolvers_path="src/resolvers.rs", timeout=8):
    try:
        builtin_serial, builtin_addrs = read_builtin_dns_ai(resolvers_path)
    except Exception as e:
        return {"status": "error", "summary": f"ошибка чтения {resolvers_path}: {e}", "details": {}}

    req = urllib.request.Request(
        DNS_AI_ENDPOINTS_URL,
        headers={"User-Agent": "ag-unlocker-build"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        return {"status": "offline", "summary": f"сеть/таймаут ({e})", "details": {}}

    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or data.get("v") != 1 or not isinstance(data.get("serial"), int):
            raise ValueError("неожиданная схема endpoints.json")
        remote_serial = data["serial"]
        updated = data.get("updated")
        remote_v4 = [str(x).strip() for x in (data.get("v4") or []) if str(x).strip()]
        remote_v6 = [str(x).strip() for x in (data.get("v6") or []) if str(x).strip()]
        remote_addrs = remote_v4 + remote_v6
        retired = {str(x).strip() for x in (data.get("retired") or []) if str(x).strip()}
    except Exception as e:
        return {"status": "error", "summary": f"ошибка разбора endpoints.json: {e}", "details": {}}

    builtin_set = set(builtin_addrs)
    remote_set = set(remote_addrs)
    missing = [a for a in remote_addrs if a not in builtin_set]
    extra = [a for a in builtin_addrs if a not in remote_set]
    retired_hit = [a for a in builtin_addrs if a in retired]
    details = {
        "builtin_serial": builtin_serial,
        "remote_serial": remote_serial,
        "updated": updated,
        "builtin_addrs": builtin_addrs,
        "remote_addrs": remote_addrs,
        "missing": missing,
        "extra": extra,
        "retired_hit": retired_hit,
    }
    if builtin_serial != remote_serial or missing or extra or retired_hit:
        return {
            "status": "stale",
            "summary": (
                f"serial в коде={builtin_serial}, на GitHub={remote_serial}"
                + (f" ({updated})" if updated else "")
            ),
            "details": details,
        }
    return {
        "status": "ok",
        "summary": f"serial {remote_serial}, {len(remote_addrs)} адресов" + (f" ({updated})" if updated else ""),
        "details": details,
    }


def read_canary_const(name, canary_rs_path=r"src\canary.rs"):
    """Reads a committed const out of src/canary.rs, so build.rs, the binary,
    this script and tools/canary_check.py cannot drift apart."""
    with open(canary_rs_path, 'r', encoding='utf-8') as f:
        src = f.read()
    m = re.search(r'pub const %s: &str = "([^"]*)"' % re.escape(name), src)
    if not m:
        raise RuntimeError("%s not found in %s" % (name, canary_rs_path))
    return m.group(1)


def release_token(version):
    """Must match canary::token_for() in Rust and token_for() in build.rs."""
    import hashlib
    seed = read_canary_const("CANARY_SEED")
    sep = read_canary_const("CANARY_SEP")
    d = hashlib.sha256((seed + sep + version).encode('utf-8')).hexdigest().upper()
    return "AGU-%s-%s-%s" % (d[0:5], d[5:10], d[10:15])


def record_canary(version, token, exe_path):
    """Appends this release to CANARIES.md.

    The token is derivable from the sources, so the ledger is a convenience, not
    a secret. Its value is being a dated, committed record of which token belongs
    to which release and which binary hash - i.e. the thing you would actually
    put in front of someone. It therefore lives at the repo root, NOT under
    release/, which is gitignored and would never be committed."""
    import hashlib
    try:
        with open(exe_path, 'rb') as f:
            sha = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        sha = "(unavailable)"

    ledger = "CANARIES.md"
    row = "| %s | `%s` | `%s` | `%s` |\n" % (
        version, token, read_canary_const("STATIC_CANARY"), sha)

    if not os.path.exists(ledger):
        header = (
            "# Release canaries\n\n"
            "Provenance record for every published build. See `src/canary.rs`\n"
            "for what these are and `tools/canary_check.py` for how to scan a\n"
            "suspect file against them. Tokens are derived from the committed\n"
            "seed, so this table is reproducible - it exists so the mapping is\n"
            "dated and committed rather than recomputed after the fact.\n\n"
            "| version | release token | static canary | sha256 of the .exe |\n"
            "|---|---|---|---|\n"
        )
        with open(ledger, 'w', encoding='utf-8') as f:
            f.write(header + row)
        return ledger

    with open(ledger, 'r', encoding='utf-8') as f:
        content = f.read()
    if "| %s |" % version in content:
        # Rebuild of an already-recorded version: refresh its row in place so the
        # hash matches the binary that actually shipped.
        content = re.sub(r'^\| %s \|.*$' % re.escape(version), row.rstrip('\n'),
                         content, flags=re.M)
        with open(ledger, 'w', encoding='utf-8') as f:
            f.write(content)
    else:
        with open(ledger, 'a', encoding='utf-8') as f:
            f.write(row)
    return ledger


# Build caches.
#
# The release profile is the slow part - fat LTO over ~300 crates into a single
# codegen unit - and this script used to end every run with `cargo clean`, so
# every build started from nothing. The caches are kept now, and pruned so they
# cannot grow: whatever the next build can reuse stays, whatever it cannot goes.
#
# A release cache - target\release for Windows, LINUX_CACHE for the Linux build -
# is pruned right after a build that SUCCEEDED, down to exactly the units that
# build used. Liveness is read, not guessed: timestamps cannot say it, because cargo
# touches nothing it finds fresh. cargo's JSON messages can - they report every
# unit the build used, fresh or rebuilt, and name its files, which carry the same
# 16-hex unit hash as the unit's build/ and .fingerprint/ directories. That naming
# is cargo's internals rather than a promise, so it is checked on every run: if
# any unit the build just used has no .fingerprint directory under its hash,
# nothing is deleted. A cache that stops shrinking is a nuisance; one pruned wrong
# makes every next build cold again, which is the thing this exists to prevent.
# A failed or interrupted build prunes nothing - half a build proves nothing about
# what is dead.
CARGO_JSON = "--message-format=json-render-diagnostics"

# `libregex-<hash>.rlib`, `build/regex-<hash>/`, `.fingerprint/regex-<hash>/`.
_UNIT_HASH = re.compile(r"-([0-9a-f]{16})(?=\.|$)")

# The rest of target\ belongs to cargo test, cargo check and rust-analyzer; a unit
# none of them has used for this long is deleted (prune_dev_cache).
DEV_CACHE_KEEP_DAYS = 14


def _unit_hash(name):
    found = _UNIT_HASH.findall(name)
    return found[-1] if found else None


def _package_name(package_id):
    """`path+file:///D:/x/Unlocker#ag_unlocker@2.13.0` -> `ag_unlocker`. The spec
    leaves the name out when it matches the directory (`.../ag_unlocker#2.13.0`)."""
    url, _, fragment = package_id.partition("#")
    if "@" in fragment:
        return fragment.split("@", 1)[0]
    return url.rstrip("/").rsplit("/", 1)[-1]


class BuildReport:
    """What cargo's JSON messages say about one build: the units it used, fresh or
    rebuilt, per profile directory, and where it put the executables."""

    def __init__(self, lines, *, record_root_artifact=False):
        self.finished = False       # cargo's own build-finished {"success": true}
        self._record_root_artifact = record_root_artifact
        self.finished_facts = []
        self.artifact_records = []
        self.build_records = []
        self.live = {}              # profile dir -> hashes of the units used there
        self.executables = {}       # bin target name -> the uplifted executable
        self.all_executables = set()
        self.own_packages = set()   # this repo's packages...
        self.own_stems = set()      # ...and their targets' file stems
        self.merge_lines(lines)

    def merge_lines(self, lines):
        for line in lines:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            reason = msg.get("reason")
            if reason == "build-finished":
                self.finished = bool(msg.get("success"))
                if self._record_root_artifact:
                    self.finished_facts.append(msg.get("success"))
            elif reason == "compiler-artifact":
                if str(msg.get("package_id", "")).startswith("path+"):
                    self.own_packages.add(_package_name(msg["package_id"]))
                    self.own_stems.add(msg["target"]["name"].replace("-", "_"))
                if msg.get("executable"):
                    self.executables[msg["target"]["name"]] = msg["executable"]
                    if self._record_root_artifact:
                        self.artifact_records.append(msg)
                    self.all_executables.add(msg["executable"])
                for path in msg.get("filenames") or []:
                    self._note(path)
            elif reason == "build-script-executed" and msg.get("out_dir"):
                self._note(msg["out_dir"])
                if self._record_root_artifact:
                    self.build_records.append(msg)

    def require_root_artifact(self, manifest, binary, same_manifest, version, *,
                              helper_digest=None):
        if len(self.finished_facts) != 1 or self.finished_facts[0] is not True:
            raise RuntimeError("Cargo build-finished success was not received")
        artifacts = set()
        for message in self.artifact_records:
            target = message.get("target", {})
            if target.get("name") != binary or "bin" not in target.get("kind", []):
                continue
            manifest_path = message.get("manifest_path")
            package_id = message.get("package_id")
            executable = message.get("executable")
            if not all(isinstance(value, str) and value for value in (manifest_path, package_id, executable)):
                raise RuntimeError("Cargo root artifact identity is malformed")
            if same_manifest(manifest, manifest_path):
                features = message.get("features")
                if not isinstance(features, list):
                    raise RuntimeError("Cargo root artifact feature metadata is malformed")
                artifacts.add((package_id, executable))
        if len(artifacts) != 1:
            raise RuntimeError("Cargo root manifest/bin executable association is missing or ambiguous")
        package_id, executable = artifacts.pop()

        expected = {"AG_FULL_VERSION": version}
        if helper_digest is not None:
            expected["AG_WSL_EXPECTED_HELPER_SHA256"] = helper_digest
        actual = {key: set() for key in expected}
        for message in self.build_records:
            if message.get("package_id") != package_id:
                continue
            env = message.get("env")
            if not isinstance(env, list):
                raise RuntimeError("Cargo root build-script environment is malformed")
            for pair in env:
                if not isinstance(pair, list) or len(pair) != 2 or not all(isinstance(value, str) for value in pair):
                    raise RuntimeError("Cargo root build-script environment is malformed")
                key, value = pair
                if key in actual:
                    actual[key].add(value)
        if any(actual[key] != {value} for key, value in expected.items()):
            raise RuntimeError("Cargo root build-script version or helper digest differs from the selected input")
        return executable

    def _note(self, path):
        # <profile>/deps/<file>, <profile>/build/<pkg>-<hash>/<file>, or .../out.
        # The executable uplifted beside deps/ carries no hash and is not noted.
        parts = re.split(r"[\\/]", path)
        n = len(parts)
        for i in (n - 2, n - 3):
            if i > 0 and (parts[i] == "deps" and i == n - 2 or parts[i] == "build"):
                unit = _unit_hash(parts[i + 1])
                if unit:
                    profile = os.path.normpath(os.sep.join(parts[:i]))
                    self.live.setdefault(profile, set()).add(unit)
                return


def cargo_build(args, env=None, *, record_root_artifact=False):
    """check_call() for a cargo build, plus its JSON messages: progress and
    diagnostics still render on the console, the messages are read off stdout."""
    proc = subprocess.Popen(args + [CARGO_JSON], stdout=subprocess.PIPE, env=env,
                            text=True, encoding="utf-8", errors="replace",
                            creationflags=BELOW_NORMAL_FLAGS)
    report = BuildReport(proc.stdout, record_root_artifact=record_root_artifact)
    if proc.wait() != 0:
        raise subprocess.CalledProcessError(proc.returncode, args)
    return report


def _entries(path):
    try:
        return list(os.scandir(path))
    except OSError:
        return []


def _tree_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def _remove(path):
    """Deletes a file or a whole tree; returns the bytes that went. Whatever is
    held open by some process stays, and the next prune tries it again."""
    if os.path.isdir(path) and not os.path.islink(path):
        before = _tree_size(path)
        shutil.rmtree(path, ignore_errors=True)
        return before - (_tree_size(path) if os.path.exists(path) else 0)
    try:
        size = os.lstat(path).st_size
        os.remove(path)
        return size
    except OSError:
        return 0


def _mb(size):
    return ("%.1f МБ" if size < 10 * 1048576 else "%.0f МБ") % (size / 1048576)


def _remove_units(profile, units):
    """Deletes these units from one profile directory: their .fingerprint/ and
    build/ directories and every file in deps/ that carries their hash."""
    freed = 0
    for sub in (".fingerprint", "build", "deps"):
        for entry in _entries(os.path.join(profile, sub)):
            if _unit_hash(entry.name) in units:
                freed += _remove(entry.path)
    return freed


def prune_release_cache(target_dir, report, whole_dir):
    """Leaves in a release cache exactly the units the build in `report` used.
    `whole_dir`: the directory holds nothing but these builds, so a profile or a
    target triple the build did not touch goes too. Returns (bytes freed, bytes
    kept), or a string saying why nothing was deleted."""
    if not report.finished:
        return "cargo не подтвердил, что сборка завершилась"
    root = os.path.normcase(os.path.abspath(target_dir))
    profiles = {}
    for profile, units in report.live.items():
        path = os.path.abspath(profile)
        try:
            inside = (os.path.commonpath([os.path.normcase(path), root]) == root
                      and os.path.normcase(path) != root)
        except ValueError:
            inside = False
        fingerprints = {_unit_hash(e.name) for e in _entries(os.path.join(path, ".fingerprint"))}
        if not inside or not units <= fingerprints:
            return "раскладка кэша не совпала с тем, что сообщил cargo"
        profiles[path] = set(units)
    if not profiles:
        return "cargo не сообщил ни одного модуля"

    freed = 0
    for profile, live in profiles.items():
        # Our own executable's unit is in no message: its report names only the
        # copy uplifted beside deps/. Where the file in deps/ carries a hash (not
        # on MSVC), it is that same file - cargo hardlinks the two - which is how
        # it is told apart from a previous generation's. If no file matches, every
        # file named after our own targets stays.
        own = set()
        for exe in report.all_executables or report.executables.values():
            if os.path.normcase(os.path.dirname(os.path.abspath(exe))) == os.path.normcase(profile):
                try:
                    st = os.stat(exe)
                    own.add((st.st_dev, st.st_ino))
                except OSError:
                    pass
        ours, matched = set(), False
        for entry in _entries(os.path.join(profile, "deps")):
            unit = _unit_hash(entry.name)
            stem = entry.name.split(".", 1)[0]
            if unit:
                stem = stem[:-len(unit) - 1]
            if stem.startswith("lib") and stem[3:] in report.own_stems:
                stem = stem[3:]
            if stem not in report.own_stems:
                continue
            try:
                st = os.stat(entry.path)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) in own:
                matched = True
                if unit:
                    live.add(unit)
            elif unit:
                ours.add(unit)
        if not matched:
            live |= ours

        dead = set()
        for sub in (".fingerprint", "build", "deps"):
            for entry in _entries(os.path.join(profile, sub)):
                unit = _unit_hash(entry.name)
                if not unit or unit in live:
                    continue
                # Our executable's fingerprint has a hash no message names (on
                # MSVC not even its file in deps/ has one). A few KB; kept.
                if sub == ".fingerprint" and entry.name[:-len(unit) - 1] in report.own_packages:
                    continue
                dead.add(unit)
        freed += _remove_units(profile, dead)

    if not whole_dir:
        return freed, sum(_tree_size(p) for p in profiles)
    # Whole directories none of this build's units live in: another profile or
    # target triple (the native Linux fallback's layout after a zigbuild, or the
    # other way round).
    kept_profiles = {os.path.normcase(p) for p in profiles}
    ancestors = {root}
    for profile in kept_profiles:
        # Every profile was checked to lie inside root, so this walks up the
        # directories between the two and stops at root.
        parent = os.path.dirname(profile)
        while parent != root and len(parent) > len(root):
            ancestors.add(parent)
            parent = os.path.dirname(parent)
    for directory in ancestors:
        for entry in _entries(directory):
            path = os.path.normcase(entry.path)
            if (entry.is_dir(follow_symlinks=False)
                    and path not in kept_profiles and path not in ancestors):
                freed += _remove(entry.path)
    return freed, _tree_size(target_dir)


def _stat_times(path):
    # os.stat, not the directory listing's copy of the times: NTFS updates the
    # access time kept in a directory's index lazily.
    try:
        st = os.stat(path)
    except OSError:
        return 0
    return max(st.st_atime, st.st_mtime)


def _last_use(path, depth):
    """Latest access or modification time among the files `depth` levels into
    `path`."""
    latest = 0
    for entry in _entries(path):
        if entry.is_dir(follow_symlinks=False):
            if depth > 1:
                latest = max(latest, _last_use(entry.path, depth - 1))
        else:
            latest = max(latest, _stat_times(entry.path))
    return latest


def _unit_last_use(unit_dir):
    """When cargo last looked at a unit: the times of its fingerprint hash file
    (`lib-regex`, beside `lib-regex.json`), which every build with the unit in its
    graph reads, fresh or not. One stat per unit - this runs over a whole test
    cache, and the repo may be on a slow disk."""
    names = {entry.name for entry in _entries(unit_dir)}
    return max([_stat_times(os.path.join(unit_dir, name))
                for name in names if name + ".json" in names] or [0])


def _profile_dirs(target_dir):
    """target/<profile> and target/<triple>/<profile>: whatever holds a .fingerprint."""
    found = []
    for entry in _entries(target_dir):
        if not entry.is_dir(follow_symlinks=False):
            continue
        for candidate in [entry] + _entries(entry.path):
            if (candidate.is_dir(follow_symlinks=False)
                    and os.path.isdir(os.path.join(candidate.path, ".fingerprint"))):
                found.append(candidate.path)
    return found


def prune_dev_cache(target_dir, release_profile):
    """The rest of target\\ - cargo test, cargo check, rust-analyzer - keeps every
    unit used in the last DEV_CACHE_KEEP_DAYS days. Nothing reports what those
    builds use, so the evidence here is the access time of each unit's
    .fingerprint files, which cargo reads for every unit of every build, fresh or
    not. If no unit at all shows a use inside the window, this disk is not keeping
    access times (or nothing was built here lately), and nothing is deleted.
    `release_profile` is prune_release_cache's and is left alone.
    Returns the bytes freed."""
    cutoff = time.time() - DEV_CACHE_KEEP_DAYS * 86400
    skip = os.path.normcase(os.path.abspath(release_profile))
    profiles = [p for p in _profile_dirs(target_dir)
                if os.path.normcase(os.path.abspath(p)) != skip]
    stale, recent = {}, False
    for profile in profiles:
        for entry in _entries(os.path.join(profile, ".fingerprint")):
            unit = _unit_hash(entry.name)
            if not unit:
                continue
            if _unit_last_use(entry.path) >= cutoff:
                recent = True
            else:
                stale.setdefault(profile, set()).add(unit)
    if not recent:
        return 0
    freed = 0
    for profile in profiles:
        if profile in stale:
            freed += _remove_units(profile, stale[profile])
            if not _entries(os.path.join(profile, ".fingerprint")):
                # Nothing of this profile is in use: its leftovers in deps/, its
                # incremental state, all of it.
                freed += _remove(profile)
                continue
        # Incremental state is named by rustc, not by cargo's unit hash, and read
        # only when its crate is compiled again.
        for entry in _entries(os.path.join(profile, "incremental")):
            if entry.is_dir(follow_symlinks=False) and _last_use(entry.path, depth=2) < cutoff:
                freed += _remove(entry.path)
    return freed


PREVIOUS_EXE_RE = re.compile(
    r"^\.(?:AG_|AI_Unlocker_setup-).+\.exe\.ag-build-[a-z0-9_]+\.previous$"
)


def cleanup_previous_exes(directory):
    """Best-effort cleanup of stale .previous binaries from prior locked builds."""
    removed = freed = 0
    for entry in _entries(directory):
        if PREVIOUS_EXE_RE.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
            freed += _remove(entry.path)
            if not os.path.exists(entry.path):
                removed += 1
    return removed, freed


def publish_windows_exe(source, destination):
    """Publish the new image without stopping a running copy of the old one."""
    directory, filename = os.path.split(destination)
    cleanup_previous_exes(directory)
    # Stage directly inside `directory` rather than `TemporaryDirectory`: on Python 3.12+
    # on Windows a temp dir gets a non-inherited 0700 DACL that `os.replace` preserves,
    # stripping Authenticated Users / Users when built elevated.
    tag = f"ag-build-{secrets.token_hex(4)}"
    fresh = os.path.join(directory, f".{filename}.{tag}.tmp")
    previous = os.path.join(directory, f".{filename}.{tag}.previous")
    try:
        # Cargo's convenience copy is a hardlink into its cache. Ship a copy.
        shutil.copy2(source, fresh)
        try:
            os.replace(fresh, destination)
        except PermissionError:
            if not os.path.isfile(destination):
                raise
            # Windows permits renaming a mapped image but denies deleting it.
            os.replace(destination, previous)
            try:
                os.replace(fresh, destination)
            except OSError as error:
                try:
                    os.replace(previous, destination)
                except OSError as rollback:
                    raise RuntimeError(
                        f"Не удалось вернуть прежний EXE из {previous}: {rollback}"
                    ) from error
                raise
            try:
                os.remove(previous)
            except PermissionError:
                print(f"[INFO] Предыдущий EXE занят запущенным процессом: {previous}")
    finally:
        if os.path.exists(fresh):
            try:
                os.remove(fresh)
            except OSError:
                pass


def find_iscc():
    configured = os.environ.get("ISCC")
    candidates = [configured] if configured else [shutil.which("ISCC.exe")]
    if not configured:
        for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"),
                     os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")):
            if base:
                candidates.extend(os.path.join(base, f"Inno Setup {major}", "ISCC.exe") for major in (7, 6))
    if not configured and os.name == "nt":
        import winreg

        key_prefix = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
                for major in (7, 6):
                    try:
                        with winreg.OpenKey(root, f"{key_prefix}\\Inno Setup {major}_is1", 0,
                                            winreg.KEY_READ | view) as key:
                            directory, _ = winreg.QueryValueEx(key, "InstallLocation")
                        if directory:
                            candidates.append(os.path.join(directory, "ISCC.exe"))
                    except FileNotFoundError:
                        continue
    for path in candidates:
        if path and os.path.isfile(path):
            return os.path.abspath(path)
    raise RuntimeError("Установите Inno Setup 6.7+ или укажите путь к ISCC.exe в переменной ISCC.")


def build_windows_installer(compiler, source, version, destination):
    with tempfile.TemporaryDirectory(prefix="ag-inno-") as staging:
        subprocess.check_call([
            compiler, "/Qp", f"/DAppVersion={version.replace('_', '.')}",
            f"/DAppExecutable={os.path.abspath(source)}", f"/DBuildOutput={staging}",
            os.path.abspath("installer.iss"),
        ], creationflags=BELOW_NORMAL_FLAGS)
        publish_windows_exe(os.path.join(staging, "setup.exe"), destination)


def installer_filename(version):
    return f"AI_Unlocker_setup-{version}.exe"


def prune_old_releases(release_dir, version):
    """Removes older build outputs and Windows images left by a rebuild.

    The release notes and scripts beside the .exe files and bundles stay.
    Every published version is on GitHub Releases; the others were test builds.
    Returns (entries removed, bytes freed)."""
    output = re.compile(r"^AG_(.+?)(_portable\.exe|\.exe|_(?:linux|macos)\.tar\.gz|_linux|_macos)$")
    installer = re.compile(r"^AI_Unlocker_setup-(.+?)(\.exe)$")
    removed = freed = 0
    for entry in _entries(release_dir):
        if PREVIOUS_EXE_RE.fullmatch(entry.name) and entry.is_file(follow_symlinks=False):
            freed += _remove(entry.path)
            if not os.path.exists(entry.path):
                removed += 1
            continue
        m = output.fullmatch(entry.name) or installer.fullmatch(entry.name)
        if not m or m.group(1) == version:
            continue
        if entry.is_dir(follow_symlinks=False) != (m.group(2) in ("_linux", "_macos")):
            continue
        freed += _remove(entry.path)
        if not os.path.exists(entry.path):
            removed += 1
    return removed, freed


def print_prune(label, target_dir, result, log_list=None):
    if isinstance(result, str):
        _log(f"[i] Кэш {label}-сборки не почищен: {result}. На сборку это не влияет.", log_list)
        return
    freed, kept = result
    line = f"[INFO] Кэш {label}-сборки: {_mb(kept)} в {target_dir}"
    if freed:
        line += f", удалено устаревшего {_mb(freed)}"
    _log(line + ".", log_list)


def _prune_aged_tree(root_dir, keep_days):
    """Deletes entries under `root_dir` not accessed/modified in `keep_days` days,
    only if at least one entry shows recent activity (guard against noatime)."""
    if not os.path.isdir(root_dir):
        return 0
    cutoff = time.time() - keep_days * 86400
    entries = _entries(root_dir)
    if not entries:
        return 0
    recent = False
    stale = []
    for entry in entries:
        ts = _last_use(entry.path, depth=3) if entry.is_dir(follow_symlinks=False) else _stat_times(entry.path)
        if ts >= cutoff:
            recent = True
        else:
            stale.append(entry.path)
    if not recent:
        return 0
    return sum(_remove(p) for p in stale)


def prune_wsl_cache(target_dir, label):
    """Run by python3 inside WSL (the Linux and macOS builds), where the cache is local."""
    with open(os.path.join(target_dir, "messages.json"), encoding="utf-8",
              errors="replace") as f:
        report = BuildReport(f)
    print_prune(label, target_dir, prune_release_cache(target_dir, report, whole_dir=True))


def prune_wsl_caches(target_dir, message_files):
    """Prunes the shared WSL cache using the union of live units from all target
    builds (Linux + macOS), cleans temporary logs, legacy dirs and old zig cache."""
    combined = BuildReport([])
    for name in message_files:
        path = os.path.join(target_dir, name)
        if not os.path.isfile(path):
            print_prune("WSL (Linux + macOS)", target_dir, f"не найден {name}")
            return
        with open(path, encoding="utf-8", errors="replace") as f:
            part = BuildReport(f)
        if not part.finished:
            print_prune("WSL (Linux + macOS)", target_dir, f"сборка {name} не завершилась")
            return
        for profile, units in part.live.items():
            combined.live.setdefault(profile, set()).update(units)
        combined.executables.update(part.executables)
        combined.all_executables.update(part.all_executables)
        combined.own_packages.update(part.own_packages)
        combined.own_stems.update(part.own_stems)
    combined.finished = True
    result = prune_release_cache(target_dir, combined, whole_dir=True)
    print_prune("WSL (Linux + macOS)", target_dir, result)
    if not isinstance(result, str):
        for entry in _entries(target_dir):
            if (entry.name.startswith("messages") and entry.name.endswith(".json")) or (
                entry.name.startswith("build") and entry.name.endswith(".log")
            ):
                _remove(entry.path)
        parent = os.path.dirname(os.path.abspath(target_dir))
        legacy_freed = 0
        for legacy in ("target-linux", "target-mac"):
            legacy_path = os.path.join(parent, legacy)
            if os.path.exists(legacy_path):
                legacy_freed += _remove(legacy_path)
        if legacy_freed:
            print(f"[INFO] Удалены старые раздельные WSL-кэши: {_mb(legacy_freed)}.")
    zig_cache = os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache"),
        "cargo-zigbuild",
    )
    zig_freed = _prune_aged_tree(zig_cache, DEV_CACHE_KEEP_DAYS)
    if zig_freed:
        print(f"[INFO] Кэш cargo-zigbuild: удалено устаревшего {_mb(zig_freed)}.")


def prune_linux_cache(target_dir):
    prune_wsl_cache(target_dir, "Linux")


# UPX packing is OFF (owner, `_4`). A packed exe is the single biggest source of
# antivirus false positives here, and a user who cannot start the tool at all is a
# worse outcome than a file three times the size. The packer below is deliberately
# kept rather than deleted - set this back to True to ship packed again.
UPX_ENABLED = False


def find_upx():
    """Locate the UPX packer. Returns the executable path or None."""
    import shutil
    found = shutil.which("upx")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\upx\upx.exe",
        r"C:\Program Files (x86)\upx\upx.exe",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "upx.exe"),
    ):
        if os.path.exists(candidate):
            return candidate
    return None


def compress_exe_inplace(exe_path):
    """Shrink the release exe in place with UPX, keeping it a directly-runnable
    .exe (no archive, no separate file).

    UPX is a runtime packer: the file on disk gets ~60-65% smaller, and the exe
    self-decompresses into memory on launch. For a ~1.5 MB binary that unpack is
    single-digit milliseconds - imperceptible - but it is the unavoidable cost of
    compressing the executable itself rather than shipping it in an archive.
    Packed exes also raise more AV false positives (already noted in README).

    Best-effort: if UPX is absent the uncompressed exe still ships.
    """
    upx = find_upx()
    if not upx:
        print("[WARNING] UPX не найден (upx в PATH, C:\\Program Files\\upx или рядом со "
              "скриптом). Сжатие пропущено - будет отгружён несжатый .exe.")
        return

    before = None
    try:
        before = os.path.getsize(exe_path)
    except OSError:
        pass
    try:
        # --best --lzma = maximum compression. UPX rewrites the file in place, so
        # the output stays AG_<ver>.exe.
        subprocess.check_call(
            [upx, "--best", "--lzma", exe_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=BELOW_NORMAL_FLAGS,
        )
    except Exception as e:
        print(f"[WARNING] Не удалось сжать exe с помощью UPX: {e}")
        return

    try:
        after = os.path.getsize(exe_path)
        if before:
            print(f"[INFO] exe сжат UPX: {before // 1024} КБ -> {after // 1024} КБ "
                  f"({after / before * 100:.0f}%).")
        else:
            print(f"[INFO] exe сжат UPX: {after // 1024} КБ.")
    except OSError:
        print("[INFO] exe сжат UPX.")


# Linux build is produced by driving a WSL distro that has a Rust toolchain, so a
# single `python build_rust.py` on Windows yields both the .exe and the Linux
# bundle. Best-effort: if WSL or cargo is missing the Windows build still ships.
PREFERRED_WSL_DISTROS = ("Ubuntu-26.04", "Ubuntu", "Ubuntu-24.04", "Ubuntu-22.04")


def _wsl_run(distro, bash_cmd, capture=True, *, binary=False, offline=False):
    """Runs a bash command inside a WSL distro (login shell, so ~/.cargo/env is
    reachable via the explicit source below). Returns CompletedProcess.

    `-e`, not `--`: after `--` wsl.exe hands the whole line to the distro's default
    shell first, which expands every `$VAR` before bash sees the command - `$HOME`
    survives that, but a variable the command sets itself arrives empty, and
    `exit $rc` arrives as `exit`, i.e. 0.

    WSL_UTF8: wsl.exe's own notices ("A localhost proxy configuration was detected
    ...", printed on some runs and not others) are UTF-16 otherwise, and their NUL
    bytes land at the start of the next line of the command's output."""
    args = ["wsl.exe", "-d", distro, "-e", "bash", "-lc", bash_cmd]
    env = dict(os.environ, WSL_UTF8="1")
    if offline:
        flags = env.get("WSLENV", "").split(":")
        flags = [flag for flag in flags if flag.partition("/")[0] != "CARGO_NET_OFFLINE"]
        env["WSLENV"] = ":".join(filter(None, [*flags, "CARGO_NET_OFFLINE/u"]))
    res = subprocess.run(
        args,
        stdout=subprocess.PIPE if capture else None,
        stderr=(subprocess.PIPE if binary else subprocess.STDOUT) if capture else None,
        env=env,
        creationflags=BELOW_NORMAL_FLAGS,
        **({} if binary else {"text": True, "encoding": "utf-8", "errors": "replace"}),
    )
    if res.stdout and not binary:
        res.stdout = res.stdout.replace("\x00", "")  # a WSL too old for WSL_UTF8
    return res


def find_wsl_distro(native_target=None):
    """The first installed WSL distro that has cargo on PATH (after sourcing the
    rustup env). None if WSL is absent or no distro can build."""
    try:
        listing = subprocess.run(
            ["wsl.exe", "-l", "-q"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-16-le", errors="replace",
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    if not listing:
        return None
    installed = [d.strip() for d in listing.splitlines() if d.strip()]
    # Preferred names first, then whatever else is installed.
    ordered = [d for d in PREFERRED_WSL_DISTROS if d in installed]
    ordered += [d for d in installed if d not in ordered]
    command = '. "$HOME/.cargo/env" 2>/dev/null; command -v cargo >/dev/null'
    if native_target is not None:
        command += ' && command -v cc >/dev/null && rustc -vV | grep -Fxq ' + shlex.quote("host: " + native_target)
    for distro in ordered:
        probe = _wsl_run(distro, command + ' && echo OK')
        output = probe.stdout or ""
        indicators = output if native_target is None else output.splitlines()
        if probe.returncode == 0 and "OK" in indicators:
            return distro
    return None


def _win_to_wsl_path(win_path):
    """D:\\a\\b -> /mnt/d/a/b, without needing wslpath."""
    p = os.path.abspath(win_path)
    drive, rest = os.path.splitdrive(p)
    rest = rest.replace("\\", "/")
    return "/mnt/%s%s" % (drive.rstrip(":").lower(), rest)


# The build machine's paths, out of the shipped binaries.
#
# Every panic location a dependency carries - winit, wgpu, ring, naga: hundreds
# of them - is an absolute path into CARGO_HOME, i.e. into the builder's home
# directory, and one reached a user's screen inside a winit error ("os error at
# /home/<builder>/.cargo/registry/src/.../winit-0.30.13/..."). rustc rewrites them
# at compile time: the home directory becomes ~, the checkout /ag_unlocker, the
# cargo home /cargo. The last matching rule wins, so the specific ones come last.
# (`profile.trim-paths` does this in one line, but is unstable in cargo 1.95.)
def remap_prefix_flags(home, repo, cargo_home):
    return ["--remap-path-prefix=%s=%s" % (src, dst)
            for src, dst in ((home, "~"), (repo, "/ag_unlocker"), (cargo_home, "/cargo"))
            if src]


def config_rustflags(triple):
    """The rustflags .cargo/config.toml gives `triple`. An environment
    CARGO_ENCODED_RUSTFLAGS *replaces* that list rather than adding to it, so the
    release build hands it over explicitly - or it would ship without the static
    CRT, and a clean Windows would refuse the exe before main (VCRUNTIME140.dll)."""
    import tomllib
    with open(os.path.join(".cargo", "config.toml"), "rb") as f:
        return list(tomllib.load(f)["target"][triple]["rustflags"])


def windows_cargo_env(version):
    env = os.environ.copy()
    env["AG_FULL_VERSION"] = version
    env.pop("AG_WSL_HELPER_SHA256", None)
    home = os.path.expanduser("~")
    cargo_home = os.environ.get("CARGO_HOME") or os.path.join(home, ".cargo")
    env.pop("RUSTFLAGS", None)
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
        config_rustflags("x86_64-pc-windows-msvc")
        + remap_prefix_flags(home, os.getcwd(), cargo_home))
    return env


def find_lld_link():
    found = shutil.which("lld-link")
    if found and os.path.isfile(found):
        return os.path.abspath(found)
    default = r"C:\Program Files\LLVM\bin\lld-link.exe"
    if os.path.isfile(default):
        return default
    return None


def check_shipped_binary(path, needles, windows, log_list=None):
    """Measured, not assumed: warns when the binary still names the build
    machine, or (Windows) still needs the Visual C++ runtime DLL."""
    try:
        with open(path, "rb") as f:
            data = f.read().lower()
    except OSError as e:
        _log(f"[WARNING] {path} не прочитан для проверки: {e}", log_list)
        return
    leaked = [n for n in needles if n and n.lower().encode("utf-8") in data]
    if leaked:
        _log(f"[WARNING] {os.path.basename(path)} содержит пути сборочной машины: {', '.join(leaked)}", log_list)
    else:
        _log(f"[INFO] {os.path.basename(path)}: путей сборочной машины нет.", log_list)
    if windows and b"vcruntime140.dll" in data:
        _log(f"[WARNING] {os.path.basename(path)} требует VCRUNTIME140.dll - "
             f"статический CRT не применился (.cargo/config.toml).", log_list)


# Oldest glibc the Linux bundle has to start on.
#
# glibc is backward compatible but not forward, and the baseline is decided by
# where the binary is *linked*, not by what it calls. Built natively on Ubuntu
# 26.04 (glibc 2.43), `_4`'s ELF picked up a GLIBC_2.39 version reference for two
# `pidfd_*` symbols out of Rust std's process-spawn fast path. The symbols
# themselves are weak and std falls back without them - but the `.gnu.version_r`
# entry is `Flags: none`, so ld.so refuses to start the file at all on anything
# older: `version 'GLIBC_2.39' not found`, before main. Nothing else in the binary
# asked for more than GLIBC_2.34.
#
# cargo-zigbuild pins the baseline at link time, so this needs no second distro.
# 2.17 is Rust std's own floor, and zig ships stubs for it: against them
# `__libc_start_main`, `dlsym` and the `pthread_*` family link to their pre-2.34
# homes in libpthread/libdl, so the 2.34 an earlier note called "the floor the
# code itself sets" was only where a *modern* glibc had moved those symbols.
# Measured 2026-09-19: a 2.17 build asks for nothing above GLIBC_2.17 and NEEDED
# holds libc, libm, libpthread, libdl - all glibc. Covers CentOS/RHEL 7, Ubuntu
# 14.04+, Debian 8+: the old servers the terminal mode is for, not only desktops.
# Raise it only if a build starts failing to link, never to make a build pass
# quietly: `linux_glibc_baseline` below is what proves the pin held.
LINUX_GLIBC = "2.17"
LINUX_TARGET = "x86_64-unknown-linux-gnu"

# The shared WSL build cache, on the distro's own filesystem. It used to be
# target-linux\ beside the sources, where every file rustc wrote crossed the 9P
# bridge onto the Windows drive - and was deleted after every build anyway.
# Sharing one target-wsl directory between Linux and macOS lets host proc-macros
# and build-dependencies compile once.
WSL_CACHE = "${XDG_CACHE_HOME:-$HOME/.cache}/ag_unlocker/target-wsl"
LINUX_CACHE = WSL_CACHE
WSL_NICE = 'if command -v ionice >/dev/null 2>&1; then _NICE="nice -n 10 ionice -c 2 -n 7"; else _NICE="nice -n 10"; fi; '


def build_windows_wsl_helper(manifest, version):
    distro = find_wsl_distro(native_target=LINUX_TARGET)
    if distro is None:
        raise RuntimeError("Windows WSL packaging requires a native x86-64 WSL Cargo, rustc, and C compiler")

    result = subprocess.run(
        ["wsl.exe", "-d", distro, "-e", "wslpath", "-a", str(manifest.parent)],
        capture_output=True, env=dict(os.environ, WSL_UTF8="1"), check=True,
    )
    repo_wsl = result.stdout.decode("utf-8").removesuffix("\n").removesuffix("\r")
    if not repo_wsl.startswith("/") or any(char in repo_wsl for char in "\r\n\0"):
        raise RuntimeError("wslpath did not return one absolute Linux path")
    manifest_wsl = repo_wsl + "/" + manifest.name
    checkout = hashlib.sha256(repo_wsl.encode("utf-8")).hexdigest()
    cache = f"${{XDG_CACHE_HOME:-$HOME/.cache}}/ag_unlocker/target-wsl-helper/{checkout}"
    cargo = shlex.join([
        "cargo", "build", "--release", "--locked", "--bin", "ag_wsl_launch",
        "--target", LINUX_TARGET, "--manifest-path", manifest_wsl, CARGO_JSON,
    ])
    paths = (
        'export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=~"$\'\\x1f\''
        + shlex.quote("--remap-path-prefix=" + repo_wsl + "=/ag_unlocker")
        + '$\'\\x1f\'"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"; '
    )
    command = (
        '. "$HOME/.cargo/env" 2>/dev/null; '
        'unset AG_WSL_HELPER_SHA256; '
        f'export AG_FULL_VERSION={shlex.quote(version)}; '
        f'cd {shlex.quote(repo_wsl)} || exit 1; T="{cache}"; '
        'case "$T" in /*) ;; *) exit 1;; esac; mkdir -p -- "$T" || exit 1; '
        + paths + 'printf "TARGET_DIR=%s\\n" "$T"; ' + cargo + ' --target-dir "$T"'
    )
    result = _wsl_run(distro, command, offline="CARGO_NET_OFFLINE" in os.environ)
    lines = (result.stdout or "").splitlines()
    if result.returncode:
        errors = "\n".join(line for line in lines if line.lstrip().startswith("error:"))
        raise RuntimeError(f"Could not build the WSL helper (exit {result.returncode}): {errors}")
    target_dirs = [line.removeprefix("TARGET_DIR=") for line in lines if line.startswith("TARGET_DIR=")]
    if len(target_dirs) != 1 or not target_dirs[0].startswith("/"):
        raise RuntimeError("WSL Cargo target directory was not received")

    def same_manifest(selected, candidate):
        check = _wsl_run(distro, f"builtin test {shlex.quote(selected)} -ef {shlex.quote(candidate)}")
        if check.returncode not in (0, 1):
            raise RuntimeError("WSL Cargo manifest identity check failed")
        return check.returncode == 0

    executable = BuildReport(lines, record_root_artifact=True).require_root_artifact(
        manifest_wsl, "ag_wsl_launch", same_manifest, version)
    if executable != f"{target_dirs[0]}/{LINUX_TARGET}/release/ag_wsl_launch":
        raise RuntimeError("WSL Cargo helper differs from the selected build artifact")
    quoted = shlex.quote(executable)
    readback = _wsl_run(distro, f"test ! -L {quoted} && test -f {quoted} && cat -- {quoted}", binary=True)
    data = readback.stdout
    if (readback.returncode or len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01"
            or data[16:18] not in (b"\x02\x00", b"\x03\x00") or data[18:20] != b"\x3e\x00"):
        raise RuntimeError("WSL helper readback is not an x86-64 Linux ELF executable")
    return data


def _version_tuple(v):
    """"2.36" -> (2, 36), so glibc versions compare numerically and 2.9 does not
    outrank 2.36 the way a string compare would."""
    out = []
    for part in str(v).split("."):
        try:
            out.append(int(part))
        except ValueError:
            out.append(0)
    return tuple(out)


def linux_glibc_baseline(distro, elf_wsl_path):
    """The highest GLIBC_x.y the ELF asks ld.so for - i.e. the oldest distro it
    actually starts on. Measured, not assumed: the 2.39 above was invisible until
    someone looked, and a silent baseline creep is exactly the failure that ships.
    Returns the version string, or None when binutils is not there to ask."""
    res = _wsl_run(
        distro,
        "objdump -T '%s' 2>/dev/null | grep -o 'GLIBC_[0-9.]*' | sort -V | tail -1"
        % elf_wsl_path,
    )
    if not res or res.returncode != 0:
        return None
    # The last line: wsl.exe may print a notice of its own ahead of it.
    found = ((res.stdout or "").strip().splitlines() or [""])[-1].strip()
    return found[len("GLIBC_"):] if found.startswith("GLIBC_") else None


def build_linux_bundle(version, output_dir, distro=None, jobs=None, defer_prune=False, log_list=None, timings=None):
    """Builds the Linux ELF in WSL and returns the installer archive or None."""
    import tarfile

    # Where the Linux target dir lived before LINUX_CACHE.
    shutil.rmtree("target-linux", ignore_errors=True)
    t0 = time.monotonic()

    try:
        if distro is None:
            distro = find_wsl_distro()
        if not distro:
            _log("[i] Linux-сборка пропущена: не найден WSL-дистрибутив с cargo "
                 "(установите rustup в WSL: 'curl https://sh.rustup.rs -sSf | sh').", log_list)
            return None
        _log(f"[INFO] Сборка Linux-версии в WSL ({distro})...", log_list)

        repo_wsl = _win_to_wsl_path(os.getcwd())
        probe = _wsl_run(
            distro,
            '. "$HOME/.cargo/env" 2>/dev/null; '
            'printf "WSL_HOME=%s\\n" "$HOME"; '
            "command -v cargo-zigbuild >/dev/null && echo OK",
        )
        probe_out = probe.stdout or ""
        has_zigbuild = bool(probe and probe.returncode == 0 and "OK" in probe_out)
        wsl_home_lines = [l.strip()[9:] for l in probe_out.splitlines() if l.strip().startswith("WSL_HOME=")]
        wsl_home = wsl_home_lines[-1] if wsl_home_lines else ""

        if has_zigbuild:
            cargo_cmd = "cargo zigbuild --release --bin ag_unlocker --target %s.%s" % (
                LINUX_TARGET, LINUX_GLIBC)
            elf_in_cache = "%s/release/ag_unlocker" % LINUX_TARGET
        else:
            # Still build - the bundle is better than no bundle - but say plainly
            # what the fallback costs, because the damage is invisible in the
            # output and lands on the user's machine as a refusal to start.
            _log(f"[WARNING] cargo-zigbuild не найден в WSL - собираю нативно. Бандл "
                 f"потребует glibc сборочной машины, а не {LINUX_GLIBC}, и не запустится "
                 f"на дистрибутивах старше неё.", log_list)
            _log("          Поставить: pip3 install --user --break-system-packages ziglang "
                 "&& cargo install cargo-zigbuild", log_list)
            cargo_cmd = "cargo build --release --bin ag_unlocker"
            elf_in_cache = "release/ag_unlocker"

        # cargo's JSON messages go to a file in the cache, for the prune below to
        # read there; its console output goes to a log beside them, and only the
        # log's tail comes back here. No pipe: cargo's own exit status is the one
        # that counts.
        remap = (
            'export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=~"$\'\\x1f\''
            '"--remap-path-prefix=%s=/ag_unlocker"$\'\\x1f\''
            '"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"; '
        ) % repo_wsl
        full_version = 'export AG_FULL_VERSION="%s"; ' % version
        jobs_env = f'export CARGO_BUILD_JOBS={int(jobs)}; ' if jobs else ""
        msg_file = "messages-linux.json" if defer_prune else "messages.json"
        log_file = "build-linux.log" if defer_prune else "build.log"
        build_cmd = (
            '. "$HOME/.cargo/env"; cd "%s" || exit 1; T="%s"; mkdir -p "$T" || exit 1; '
            + WSL_NICE + remap + full_version + jobs_env +
            'echo "TARGET_DIR=$T"; '
            '$_NICE %s --target-dir "$T" %s >"$T/%s" 2>"$T/%s"; rc=$?; '
            'if [ $rc -eq 0 ]; then tail -n 3 "$T/%s"; else tail -n 40 "$T/%s"; fi; '
            'exit $rc'
        ) % (repo_wsl, LINUX_CACHE, cargo_cmd, CARGO_JSON, msg_file, log_file, log_file, log_file)
        res = _wsl_run(distro, build_cmd, capture=True)
        lines = [l.rstrip() for l in (res.stdout or "").splitlines() if l.strip()]
        marker = [l.strip() for l in lines if l.strip().startswith("TARGET_DIR=")]
        target_dir = marker[0][len("TARGET_DIR="):] if marker else None
        shown = "\n".join(l for l in lines if not l.strip().startswith("TARGET_DIR="))
        if shown:
            _log(shown, log_list)
        if res.returncode != 0 or not target_dir:
            _log("[WARNING] Linux-сборка не удалась (см. вывод выше).", log_list)
            return None

        elf = "%s/%s" % (target_dir, elf_in_cache)
        bundle = os.path.join(output_dir, f"AG_{version}_linux")
        if os.path.exists(bundle):
            shutil.rmtree(bundle, ignore_errors=True)
        os.makedirs(bundle, exist_ok=True)

        # Verify ELF exists, inspect its glibc baseline, and copy it in one WSL call.
        check_and_copy = _wsl_run(
            distro,
            'test -f "%s" || { echo "NOELF"; exit 1; }; '
            'GL=$(objdump -T "%s" 2>/dev/null | grep -o "GLIBC_[0-9.]*" | sort -V | tail -1); '
            'echo "GLIBC=${GL#GLIBC_}"; '
            'cp "%s" "%s/ag_unlocker"' % (elf, elf, elf, _win_to_wsl_path(bundle)),
        )
        copy_out = check_and_copy.stdout or ""
        if "NOELF" in copy_out:
            _log(f"[WARNING] ELF не найден по пути {elf} - Linux-бандл не собран.", log_list)
            return None
        glibc_lines = [l.strip()[6:] for l in copy_out.splitlines() if l.strip().startswith("GLIBC=")]
        baseline = glibc_lines[-1] if glibc_lines and glibc_lines[-1] else None
        if baseline is None:
            _log("[WARNING] Планка glibc не проверена. Проверьте objdump в WSL.", log_list)
            return None
        if _version_tuple(baseline) > _version_tuple(LINUX_GLIBC):
            _log(f"[WARNING] ELF требует glibc {baseline}, хотя собирался под "
                 f"{LINUX_GLIBC} - планка не удержана, проверьте цель сборки.", log_list)
            return None
        if check_and_copy.returncode != 0:
            _log(f"[WARNING] ELF не скопирован в бандл: {copy_out.strip()}", log_list)
            return None
        _log(f"[INFO] Linux-бандл требует glibc {baseline} и старше.", log_list)

        for name in ("launch.sh", "install.sh", "README.md"):
            shutil.copy2(os.path.join("linux", name), os.path.join(bundle, name))

        # Best-effort icon: convert icon.ico -> icon.png if Pillow is present.
        try:
            from PIL import Image
            ico = "icon.ico"
            if os.path.exists(ico):
                img = Image.open(ico)
                # Largest frame for a crisp menu icon.
                if hasattr(img, "n_frames") and img.n_frames > 1:
                    best, best_area = 0, 0
                    for i in range(img.n_frames):
                        img.seek(i)
                        area = img.size[0] * img.size[1]
                        if area > best_area:
                            best, best_area = i, area
                    img.seek(best)
                img.convert("RGBA").save(os.path.join(bundle, "icon.png"))
        except Exception:
            pass  # Icon is cosmetic; the .desktop falls back to a theme icon.

        # A .tar.gz for easy transfer to the VM, with the exec bits preserved.
        tar_path = bundle + ".tar.gz"
        if os.path.exists(tar_path):
            os.remove(tar_path)

        def _exec_bits(tarinfo):
            base = os.path.basename(tarinfo.name)
            if base in ("ag_unlocker", "launch.sh", "install.sh") or base.endswith(".desktop"):
                tarinfo.mode = 0o755
            return tarinfo

        with tarfile.open(tar_path, "w:gz", compresslevel=6) as tar:
            tar.add(bundle, arcname=f"AG_{version}_linux", filter=_exec_bits)

        check_shipped_binary(os.path.join(bundle, "ag_unlocker"),
                             [wsl_home + "/", "/.cargo/registry"] if wsl_home else ["/.cargo/registry"],
                             windows=False, log_list=log_list)

        elf_size = os.path.getsize(os.path.join(bundle, "ag_unlocker")) // 1024
        _log(f"[УСПЕХ] Linux-бандл: {bundle} (ELF {elf_size} КБ)", log_list)
        _log(f"        Архив для переноса на машину: {tar_path}", log_list)

        if not defer_prune:
            pruned = _wsl_run(
                distro,
                'python3 -B -c "import sys; sys.path.insert(0, sys.argv[1]); '
                'import build_rust; build_rust.prune_linux_cache(sys.argv[2])" "%s" "%s"'
                % (repo_wsl, target_dir),
            )
            said = (pruned.stdout or "").strip().splitlines()
            if pruned.returncode == 0:
                _log("\n".join(said), log_list)
            else:
                _log("[i] Кэш Linux-сборки не почищен (нужен python3 в WSL): %s"
                     % (said[-1] if said else "нет ответа"), log_list)
        if timings is not None:
            timings["linux"] = time.monotonic() - t0
        return tar_path
    except Exception as e:
        _log(f"[WARNING] Linux-сборка пропущена из-за ошибки: {e}", log_list)
        return None


# The Apple-Silicon build, cross-compiled in the same WSL distro as the Linux one
# (owner, 2026-11-07: one `python build_rust.py` yields all three). It used to
# exist only on a GitHub Actions macos-14 runner (D43), which builds what was
# pushed, not this working tree, and needs the private route files as repo
# secrets. cargo-zigbuild links Mach-O itself; what it lacks is Apple's
# frameworks (eframe links AppKit, Metal, QuartzCore), so an extracted
# MacOSX*.sdk is needed once, under MACOS_SDK_DIR in the distro. zig's linker
# ad-hoc signs an arm64 executable, which is all the kernel demands to run it
# once the quarantine flag is gone (the launcher strips it); the patcher re-signs
# the files it edits on the Mac itself (G88), so no codesign is needed here.
MACOS_TARGET = "aarch64-apple-darwin"
# Asked for, not obtained: zig's linker writes its own floor into LC_BUILD_VERSION
# (measured minos 13.0 with zig 0.16), so the bundle starts on macOS 13+. Kept so
# cc-rs builds the C parts (ring) for the same or an older system.
MACOS_DEPLOYMENT_TARGET = "11.0"
MACOS_SDK_DIR = "${XDG_DATA_HOME:-$HOME/.local/share}/macos-sdk"
MACOS_CACHE = WSL_CACHE

LC_CODE_SIGNATURE = 0x1D


def macho_is_signed(path):
    """True when the thin 64-bit Mach-O carries an LC_CODE_SIGNATURE, False when
    it does not, None when the file is not one. Measured rather than trusted:
    an unsigned arm64 binary is killed by the kernel before main."""
    import struct
    try:
        with open(path, "rb") as f:
            head = f.read(32)
            if len(head) < 32 or struct.unpack("<I", head[:4])[0] != 0xFEEDFACF:
                return None
            ncmds, sizeofcmds = struct.unpack("<II", head[16:24])
            cmds = f.read(sizeofcmds)
    except OSError:
        return None
    off = 0
    for _ in range(ncmds):
        if off + 8 > len(cmds):
            break
        cmd, size = struct.unpack("<II", cmds[off:off + 8])
        if cmd == LC_CODE_SIGNATURE:
            return True
        if size == 0:
            break
        off += size
    return False


def write_macos_icns(ico_path, icns_path):
    """Best-effort converts `assets/icon_macos.png` (or `ico_path`) to a Retina Apple ICNS."""
    import io
    import struct
    try:
        from PIL import Image
    except ImportError:
        return False
    mac_png = os.path.join(os.path.dirname(os.path.abspath(ico_path)), "assets", "icon_macos.png")
    src_path = mac_png if os.path.isfile(mac_png) else ico_path
    if not os.path.isfile(src_path):
        return False
    try:
        img = Image.open(src_path)
        if hasattr(img, "n_frames") and img.n_frames > 1:
            best, best_area = 0, 0
            for i in range(img.n_frames):
                img.seek(i)
                area = img.size[0] * img.size[1]
                if area > best_area:
                    best, best_area = i, area
            img.seek(best)
        rgba = img.convert("RGBA")
        resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS", Image.BICUBIC)
        chunks = bytearray()
        for tag, size in (
            (b"ic10", 1024),
            (b"ic09", 512),
            (b"ic08", 256),
            (b"ic07", 128),
            (b"ic12", 64),
            (b"ic11", 32),
        ):
            if size > rgba.width:
                continue
            resized = rgba if rgba.size == (size, size) else rgba.resize((size, size), resample)
            buf = io.BytesIO()
            resized.save(buf, format="PNG", optimize=True)
            png = buf.getvalue()
            chunks += tag + struct.pack(">I", 8 + len(png)) + png
        os.makedirs(os.path.dirname(icns_path), exist_ok=True)
        with open(icns_path, "wb") as f:
            f.write(b"icns" + struct.pack(">I", 8 + len(chunks)) + chunks)
        return True
    except Exception:
        return False


def verify_macos_app_bundle(app_dir, expected_identifier="com.confeden.ai-unlocker"):
    """Verifies that `app_dir` is a properly sealed ad-hoc .app bundle."""
    import hashlib
    import plistlib
    import struct

    contents = os.path.join(app_dir, "Contents")
    info_path = os.path.join(contents, "Info.plist")
    res_path = os.path.join(contents, "_CodeSignature", "CodeResources")
    exe_path = os.path.join(contents, "MacOS", "ag_unlocker")
    for label, path in (
        ("Contents/Info.plist", info_path),
        ("Contents/_CodeSignature/CodeResources", res_path),
        ("Contents/MacOS/ag_unlocker", exe_path),
    ):
        if not os.path.isfile(path):
            return False, f"отсутствует {label}"

    try:
        with open(info_path, "rb") as f:
            info_bytes = f.read()
        with open(res_path, "rb") as f:
            res_bytes = f.read()
        plistlib.loads(res_bytes)
        with open(exe_path, "rb") as f:
            data = f.read()
    except Exception as e:
        return False, f"ошибка чтения файлов бандла: {e}"

    if len(data) < 32:
        return False, "Mach-O слишком короткий"
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<8I", data, 0)
    if magic != 0xFEEDFACF or 32 + sizeofcmds > len(data):
        return False, "некорректный заголовок 64-bit Mach-O"

    linkedit_end = None
    sig_off = sig_size = None
    off = 32
    for _ in range(ncmds):
        if off + 8 > 32 + sizeofcmds:
            break
        cmd, cmdsize = struct.unpack_from("<2I", data, off)
        if cmdsize < 8 or off + cmdsize > 32 + sizeofcmds:
            return False, "некорректная load command в Mach-O"
        if cmd == 0x19 and cmdsize >= 56:
            segname = data[off + 8:off + 24].split(b"\x00", 1)[0]
            if segname == b"__LINKEDIT":
                _, _, fileoff, filesize = struct.unpack_from("<4Q", data, off + 24)
                linkedit_end = fileoff + filesize
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            sig_off, sig_size = struct.unpack_from("<2I", data, off + 8)
        off += cmdsize

    if sig_off is None or sig_size is None:
        return False, "отсутствует LC_CODE_SIGNATURE"
    if sig_off + sig_size != len(data):
        return False, "LC_CODE_SIGNATURE не доходит до конца файла"
    if linkedit_end is None or linkedit_end != sig_off + sig_size:
        return False, "__LINKEDIT не совпадает с LC_CODE_SIGNATURE"

    sb = data[sig_off:sig_off + sig_size]
    if len(sb) < 12:
        return False, "SuperBlob подписи усечён"
    sb_magic, sb_len, sb_cnt = struct.unpack_from(">3I", sb, 0)
    if sb_magic != 0xFADE0CC0 or sb_len > len(sb) or 12 + sb_cnt * 8 > len(sb):
        return False, "некорректный SuperBlob подписи"

    cd_off = None
    for i in range(sb_cnt):
        btype, boff = struct.unpack_from(">2I", sb, 12 + i * 8)
        if btype == 0:
            cd_off = boff
            break
    if cd_off is None or cd_off + 40 > len(sb):
        return False, "отсутствует CodeDirectory"

    bmagic, blen = struct.unpack_from(">2I", sb, cd_off)
    if bmagic != 0xFADE0C02 or cd_off + blen > len(sb) or blen < 40:
        return False, "некорректный CodeDirectory"
    (_, cflags, hash_off, ident_off, n_spec, _, _, hash_size, hash_type, _, _, _) = (
        struct.unpack_from(">IIIIIIIBBBBI", sb, cd_off + 8)
    )
    if not (cflags & 0x0002):
        return False, f"нет флага CS_ADHOC (flags={hex(cflags)})"
    if cflags & 0x20000:
        return False, f"остался флаг CS_LINKER_SIGNED (flags={hex(cflags)})"
    if ident_off >= blen:
        return False, "некорректный identOffset в CodeDirectory"
    ident_slice = sb[cd_off + ident_off:cd_off + blen]
    nul = ident_slice.find(b"\x00")
    if nul < 0:
        return False, "идентификатор в CodeDirectory не завершён NUL"
    ident = ident_slice[:nul].decode("utf-8", errors="replace")
    if ident != expected_identifier:
        return False, f"идентификатор подписи {ident!r} вместо {expected_identifier!r}"
    if hash_type != 2 or hash_size != 32:
        return False, f"ожидался SHA-256 CodeDirectory (type={hash_type}, size={hash_size})"
    if n_spec < 3 or hash_off < 3 * hash_size or cd_off + hash_off > len(sb):
        return False, f"недостаточно special slots ({n_spec}) для Info.plist и CodeResources"

    slot_1 = sb[cd_off + hash_off - 1 * 32:cd_off + hash_off]
    slot_3 = sb[cd_off + hash_off - 3 * 32:cd_off + hash_off - 2 * 32]
    if slot_1 != hashlib.sha256(info_bytes).digest():
        return False, "хэш Info.plist не совпадает со special slot -1"
    if slot_3 != hashlib.sha256(res_bytes).digest():
        return False, "хэш CodeResources не совпадает со special slot -3"
    return True, "ad-hoc bundle signature ok"


def build_macos_bundle(version, output_dir, distro=None, jobs=None, defer_prune=False, log_list=None, timings=None):
    """Cross-builds the arm64 Mach-O in WSL and returns the installer archive or None."""
    import tarfile
    t0 = time.monotonic()

    try:
        if distro is None:
            distro = find_wsl_distro()
        if not distro:
            _log("[i] macOS-сборка пропущена: не найден WSL-дистрибутив с cargo.", log_list)
            return None
        repo_wsl = _win_to_wsl_path(os.getcwd())
        probe = _wsl_run(
            distro,
            '. "$HOME/.cargo/env" 2>/dev/null; export PATH="$HOME/.local/bin:$PATH"; '
            'echo "WSL_HOME=$HOME"; '
            'command -v cargo-zigbuild >/dev/null || { echo NOZIG; exit 0; }; '
            'command -v rcodesign >/dev/null || { echo NORCODESIGN; exit 0; }; '
            'rustup target list --installed | grep -qx %s || rustup target add %s >/dev/null 2>&1; '
            'rustup target list --installed | grep -qx %s || { echo NOTARGET; exit 0; }; '
            'S=$(ls -d %s/MacOSX*.sdk 2>/dev/null | sort -V | tail -1); '
            '[ -n "$S" ] && echo "SDK=$S" || echo NOSDK'
            % (MACOS_TARGET, MACOS_TARGET, MACOS_TARGET, MACOS_SDK_DIR),
        )
        out = probe.stdout or ""
        if "NOZIG" in out:
            _log("[i] macOS-сборка пропущена: нет cargo-zigbuild в WSL "
                 "(pip3 install --user --break-system-packages ziglang && cargo install cargo-zigbuild).", log_list)
            return None
        if "NORCODESIGN" in out:
            _log("[i] macOS-сборка пропущена: нет rcodesign в WSL (~/.local/bin/rcodesign).", log_list)
            return None
        if "NOTARGET" in out:
            _log(f"[i] macOS-сборка пропущена: не ставится цель {MACOS_TARGET} "
                 f"(rustup target add {MACOS_TARGET}).", log_list)
            return None
        sdk = [l.strip()[4:] for l in out.splitlines() if l.strip().startswith("SDK=")]
        if not sdk:
            _log("[i] macOS-сборка пропущена: нет macOS SDK. Распакуйте MacOSX<ver>.sdk в "
                 "~/.local/share/macos-sdk/ внутри WSL.", log_list)
            return None
        sdk = sdk[-1]
        wsl_home_lines = [l.strip()[9:] for l in out.splitlines() if l.strip().startswith("WSL_HOME=")]
        wsl_home = wsl_home_lines[-1] if wsl_home_lines else ""
        _log(f"[INFO] Сборка macOS-версии в WSL ({distro}, {sdk.rsplit('/', 1)[-1]})...", log_list)

        # Same shape as the Linux build: cargo's own exit status counts, JSON to a
        # file for the cache prune, only the log's tail comes back.
        remap = (
            'export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=~"$\'\\x1f\''
            '"--remap-path-prefix=%s=/ag_unlocker"$\'\\x1f\''
            '"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"; '
        ) % repo_wsl
        jobs_env = f'export CARGO_BUILD_JOBS={int(jobs)}; ' if jobs else ""
        msg_file = "messages-macos.json" if defer_prune else "messages.json"
        log_file = "build-macos.log" if defer_prune else "build.log"
        build_cmd = (
            '. "$HOME/.cargo/env"; export PATH="$HOME/.local/bin:$PATH"; '
            'cd "%s" || exit 1; T="%s"; mkdir -p "$T" || exit 1; '
            + WSL_NICE + remap + jobs_env +
            'export AG_FULL_VERSION="%s" SDKROOT="%s" MACOSX_DEPLOYMENT_TARGET="%s"; '
            'echo "TARGET_DIR=$T"; '
            '$_NICE cargo zigbuild --release --bin ag_unlocker --target %s --target-dir "$T" %s '
            '>"$T/%s" 2>"$T/%s"; rc=$?; '
            'if [ $rc -eq 0 ]; then tail -n 3 "$T/%s"; else tail -n 40 "$T/%s"; fi; '
            'exit $rc'
        ) % (repo_wsl, MACOS_CACHE, version, sdk, MACOS_DEPLOYMENT_TARGET, MACOS_TARGET, CARGO_JSON,
             msg_file, log_file, log_file, log_file)
        res = _wsl_run(distro, build_cmd, capture=True)
        lines = [l.rstrip() for l in (res.stdout or "").splitlines() if l.strip()]
        marker = [l.strip() for l in lines if l.strip().startswith("TARGET_DIR=")]
        target_dir = marker[0][len("TARGET_DIR="):] if marker else None
        shown = "\n".join(l for l in lines if not l.strip().startswith("TARGET_DIR="))
        if shown:
            _log(shown, log_list)
        if res.returncode != 0 or not target_dir:
            _log("[WARNING] macOS-сборка не удалась (см. вывод выше) - macOS-бандл не обновлён.", log_list)
            return None

        binary = "%s/%s/release/ag_unlocker" % (target_dir, MACOS_TARGET)
        name = f"AG_{version}_macos"
        bundle = os.path.join(output_dir, name)
        if os.path.exists(bundle):
            shutil.rmtree(bundle, ignore_errors=True)
        app_dir = os.path.join(bundle, "AI Unlocker.app")
        contents_dir = os.path.join(app_dir, "Contents")
        macos_dir = os.path.join(contents_dir, "MacOS")
        os.makedirs(macos_dir, exist_ok=True)
        shipped = os.path.join(macos_dir, "ag_unlocker")
        copied = _wsl_run(distro, 'cp "%s" "%s"' % (binary, _win_to_wsl_path(shipped)))
        if copied.returncode != 0:
            _log(f"[WARNING] Mach-O не скопирован в бандл: {(copied.stdout or '').strip()}", log_list)
            shutil.rmtree(bundle, ignore_errors=True)
            return None
        signed = macho_is_signed(shipped)
        if not signed:
            _log("[WARNING] macOS-бинарник %s - на arm64 он не запустится; бандл не собран."
                 % ("не arm64 Mach-O" if signed is None else "без подписи (LC_CODE_SIGNATURE)"), log_list)
            shutil.rmtree(bundle, ignore_errors=True)
            return None

        has_icon = write_macos_icns("icon.ico", os.path.join(contents_dir, "Resources", "AppIcon.icns"))
        major, minor, patch, *build = version.replace("_", ".").split(".")
        plist_data = {
            "CFBundleDisplayName": "AI Unlocker",
            "CFBundleName": "AI Unlocker",
            "CFBundleExecutable": "ag_unlocker",
            "CFBundleIdentifier": "com.confeden.ai-unlocker",
            "CFBundlePackageType": "APPL",
            "LSMinimumSystemVersion": "13.0",
            "CFBundleShortVersionString": f"{major}.{minor}.{patch}",
            "CFBundleVersion": f"{major}.{minor}.{int(patch) * 100 + int((build or ['0'])[0])}",
            "NSHighResolutionCapable": True,
        }
        if has_icon:
            plist_data["CFBundleIconFile"] = "AppIcon"
        with open(os.path.join(contents_dir, "Info.plist"), "wb") as f:
            plistlib.dump(plist_data, f)

        app_wsl = _win_to_wsl_path(app_dir)
        sign_cmd = (
            'export PATH="$HOME/.local/bin:$PATH"; '
            + WSL_NICE +
            'TMP=$(mktemp -d) || exit 1; '
            'trap \'rm -rf "$TMP"\' EXIT; '
            'cp -R "%s" "$TMP/AI Unlocker.app" || exit 1; '
            '$_NICE rcodesign sign "$TMP/AI Unlocker.app" || exit 1; '
            'mkdir -p "%s/Contents/_CodeSignature" || exit 1; '
            'cp "$TMP/AI Unlocker.app/Contents/MacOS/ag_unlocker" "%s/Contents/MacOS/ag_unlocker" || exit 1; '
            'cp "$TMP/AI Unlocker.app/Contents/_CodeSignature/CodeResources" "%s/Contents/_CodeSignature/CodeResources" || exit 1'
            % (app_wsl, app_wsl, app_wsl, app_wsl)
        )
        resign_res = _wsl_run(distro, sign_cmd, capture=True)
        if resign_res.returncode != 0:
            _log(f"[WARNING] Не удалось подписать AI Unlocker.app через rcodesign: {(resign_res.stdout or '').strip()}", log_list)
            shutil.rmtree(bundle, ignore_errors=True)
            return None
        ok, reason = verify_macos_app_bundle(app_dir)
        if not ok:
            _log(f"[WARNING] macOS-бандл не прошёл проверку подписи ({reason}) - бандл не собран.", log_list)
            shutil.rmtree(bundle, ignore_errors=True)
            return None
        _log("[INFO] AI Unlocker.app подписан ad-hoc (rcodesign, с CodeResources).", log_list)

        with open(os.path.join("macos", "install.sh"), "r", encoding="utf-8") as f:
            install_sh = f.read().replace("\r\n", "\n")
        with open(os.path.join(bundle, "Установить.command"), "w", encoding="utf-8", newline="\n") as f:
            f.write(install_sh)

        tar_path = bundle + ".tar.gz"
        if os.path.exists(tar_path):
            os.remove(tar_path)

        def _exec_bits(tarinfo):
            if tarinfo.isdir() or os.path.basename(tarinfo.name) in ("ag_unlocker", "Установить.command"):
                tarinfo.mode = 0o755
            elif tarinfo.isfile():
                tarinfo.mode = 0o644
            return tarinfo

        with tarfile.open(tar_path, "w:gz", compresslevel=6) as tar:
            tar.add(bundle, arcname=name, filter=_exec_bits)

        check_shipped_binary(shipped,
                             [wsl_home + "/", "/.cargo/registry"] if wsl_home else ["/.cargo/registry"],
                             windows=False, log_list=log_list)
        _log(f"[УСПЕХ] macOS-бандл: {bundle} (Mach-O {os.path.getsize(shipped) // 1024} КБ)", log_list)
        _log(f"        Архив для переноса на Mac: {tar_path}", log_list)

        if not defer_prune:
            pruned = _wsl_run(
                distro,
                'python3 -B -c "import sys; sys.path.insert(0, sys.argv[1]); '
                'import build_rust; build_rust.prune_wsl_cache(sys.argv[2], sys.argv[3])" "%s" "%s" macOS'
                % (repo_wsl, target_dir),
            )
            said = (pruned.stdout or "").strip().splitlines()
            if pruned.returncode == 0:
                _log("\n".join(said), log_list)
            else:
                _log("[i] Кэш macOS-сборки не почищен (нужен python3 в WSL): %s"
                     % (said[-1] if said else "нет ответа"), log_list)
        if timings is not None:
            timings["macos"] = time.monotonic() - t0
        return tar_path
    except Exception as e:
        _log(f"[WARNING] macOS-сборка пропущена из-за ошибки: {e}", log_list)
        return None


def _report_dns_ai_check(result, allow_stale, require_fresh):
    status = result.get("status")
    summary = result.get("summary", "")
    details = result.get("details") or {}
    if status == "ok":
        print(f"[INFO] DNS-AI endpoints.json актуален ({summary}).")
        return
    if status in ("offline", "error"):
        print(f"[WARNING] Не удалось сверить DNS-AI endpoints.json: {summary} (сборка продолжена).")
        return
    print(f"[WARNING] DNS-AI адреса в src/resolvers.rs расходятся с endpoints.json ({summary}):")
    if details.get("missing"):
        print(f"          Добавить из GitHub: {', '.join(details['missing'])}")
    if details.get("extra"):
        print(f"          Лишние в коде: {', '.join(details['extra'])}")
    if details.get("retired_hit"):
        print(f"          Устаревшие (retired): {', '.join(details['retired_hit'])}")
    if require_fresh and not allow_stale:
        raise RuntimeError(
            "DNS-AI адреса в src/resolvers.rs устарели относительно endpoints.json. "
            "Обновите src/resolvers.rs или запустите с --allow-stale-dns-ai."
        )


def _package_file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def publish_windows_wsl_bundle(executable, destination, version, helper, helper_digest, installer):
    release = destination.parent
    release.mkdir(exist_ok=True)
    release_identity = release.lstat()
    if not stat.S_ISDIR(release_identity.st_mode) or release_identity.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise RuntimeError("Windows WSL release directory must be an ordinary directory")
    if os.path.lexists(destination):
        raise FileExistsError(f"Windows WSL package destination is occupied: {destination}")

    exe_name = f"AG_{version}.exe"
    siblings = {
        "ag_wsl_launch": helper,
        "helper.sha256": (helper_digest + "\n").encode("ascii"),
        "install-helper.sh": installer,
    }
    with tempfile.TemporaryDirectory(prefix=".ag-wsl-build-", dir=release) as temporary:
        staging = Path(temporary)
        staged_exe = staging / exe_name
        source_digest = _package_file_sha256(executable)
        shutil.copy2(executable, staged_exe)
        if not source_digest == _package_file_sha256(staged_exe) == _package_file_sha256(executable):
            raise RuntimeError("Windows Cargo executable differs from the staged package copy")
        for name, data in siblings.items():
            with (staging / name).open("xb") as stream:
                stream.write(data)

        def receive(directory):
            entries = {entry.name: entry for entry in directory.iterdir()}
            if set(entries) != {*siblings, exe_name}:
                raise RuntimeError("Windows WSL package member set differs from the selected inputs")
            for entry in entries.values():
                info = entry.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                    raise RuntimeError(f"Windows WSL package member is not an ordinary file: {entry.name}")
            if _package_file_sha256(directory / exe_name) != source_digest:
                raise RuntimeError("Windows WSL executable readback differs")
            if any((directory / name).read_bytes() != data for name, data in siblings.items()):
                raise RuntimeError("Windows WSL sibling readback differs")

        receive(staging)
        if not os.path.samestat(release_identity, release.lstat()):
            raise RuntimeError("Windows WSL release directory changed during staging")
        # Windows rename refuses an existing destination and publishes the whole directory.
        staged_identity = staging.lstat()
        os.rename(staging, destination)
        if not os.path.samestat(staged_identity, destination.lstat()):
            raise RuntimeError("Windows WSL package association changed during publication")
        receive(destination)
    return destination / exe_name


def build_windows_wsl_bundle(version, cargo_version):
    import tomllib

    if os.name != "nt":
        raise RuntimeError("Windows WSL packaging requires a Windows host")
    if UPX_ENABLED:
        raise RuntimeError("Windows WSL packaging requires the unmodified checked Cargo executable")
    manifest = Path("Cargo.toml").resolve(strict=True)
    source_manifest = manifest.read_bytes()
    if tomllib.loads(source_manifest.decode("utf-8"))["package"]["version"] != cargo_version:
        raise RuntimeError("Cargo manifest version differs from the selected Windows WSL package version")
    release = manifest.parent / "release"
    destination = release / f"AG_{version}_windows_wsl"
    if os.path.lexists(destination):
        raise FileExistsError(f"Windows WSL package destination is occupied: {destination}")
    installer_path = manifest.parent / "wsl" / "install-helper.sh"
    installer = installer_path.read_bytes()
    if not installer or b"\r" in installer:
        raise RuntimeError("Windows WSL installer must be the nonempty LF source")
    lock_path = manifest.parent / "Cargo.lock"
    source_lock = lock_path.read_bytes()

    print("[INFO] Сборка Linux-помощника WSL...")
    helper = build_windows_wsl_helper(manifest, version)
    helper_digest = hashlib.sha256(helper).hexdigest()
    env = windows_cargo_env(version)
    env["AG_WSL_HELPER_SHA256"] = helper_digest
    target = "x86_64-pc-windows-msvc"
    target_dir = manifest.parent / "target"
    args = ["cargo", "build", "--release", "--locked", "--bin", "ag_unlocker",
            "--target", target, "--target-dir", str(target_dir), "--manifest-path", str(manifest)]
    print("[INFO] Сборка Windows-программы для пакета WSL...")
    report = cargo_build(args, env=env, record_root_artifact=True)
    reported = report.require_root_artifact(str(manifest), "ag_unlocker", os.path.samefile, version,
                                           helper_digest=helper_digest)
    executable = target_dir / target / "release" / "ag_unlocker.exe"
    if not os.path.samefile(reported, executable):
        raise RuntimeError("Windows Cargo executable differs from the selected artifact")
    if (manifest.read_bytes() != source_manifest or lock_path.read_bytes() != source_lock
            or installer_path.read_bytes() != installer):
        raise RuntimeError("WSL package manifest, lockfile, or installer changed during compilation")

    out_path = publish_windows_wsl_bundle(executable, destination, version, helper, helper_digest, installer)
    check_shipped_binary(out_path, [os.path.expanduser("~") + "\\", "\\.cargo\\registry"], windows=True)
    print(f"[УСПЕХ] Пакет Windows с WSL: {destination}")


def _cleanup_orphaned_staging(target_dir):
    for entry in _entries(target_dir):
        if entry.is_dir(follow_symlinks=False) and entry.name.startswith("ag-packages-"):
            _remove(entry.path)


def sync_tariffs_to_vitrina():
    import html as _html
    tariffs_path = os.path.abspath("tariffs.json")
    vitrina_html = os.path.normpath(os.path.join(os.getcwd(), "..", "Nova.gratis", "site", "store", "index.html"))
    if not os.path.isfile(tariffs_path) or not os.path.isfile(vitrina_html):
        return
    with open(tariffs_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    def render_inline_links(text):
        parts = []
        pos = 0
        for m in re.finditer(r"\[([^\]]+)\]\((https://[^)]+)\)", text):
            parts.append(_html.escape(text[pos:m.start()]))
            parts.append(
                f'<a href="{_html.escape(m.group(2))}" target="_blank" rel="noopener noreferrer">'
                f'{_html.escape(m.group(1))}</a>'
            )
            pos = m.end()
        parts.append(_html.escape(text[pos:]))
        return "".join(parts)

    def render_section(sec):
        items = "\n".join(f"            <li>{render_inline_links(p)}</li>" for p in sec["points"])
        note_html = ""
        note = sec.get("support_note")
        if note:
            note_html = (
                f'\n          <p class="muted">{_html.escape(note["prefix"])}'
                f'<a href="{_html.escape(note["url"])}" target="_blank" rel="noopener noreferrer">'
                f'{_html.escape(note["link_text"])}</a>{_html.escape(note["suffix"])}</p>'
            )
        return (
            f'          <p><strong>{_html.escape(sec["title"])}</strong> — {_html.escape(sec["subtitle"])}</p>\n'
            f"          <ul>\n{items}\n          </ul>{note_html}"
        )

    inner = "\n".join([
        f'          <p>{render_inline_links(data["intro"])}</p>',
        render_section(data["free"]),
        render_section(data["paid"]),
        f'          <p class="muted">{render_inline_links(data["outro"])}</p>',
    ])
    replacement = f"<!-- TARIFFS:START -->\n{inner}\n          <!-- TARIFFS:END -->"
    with open(vitrina_html, "r", encoding="utf-8") as f:
        src = f.read()
    updated = re.sub(r"<!-- TARIFFS:START -->.*?<!-- TARIFFS:END -->", replacement, src, flags=re.DOTALL)
    if updated != src:
        with open(vitrina_html, "w", encoding="utf-8", newline="\n") as f:
            f.write(updated)
        print("[INFO] Тарифы FREE/PAID синхронизированы с Витриной")
    else:
        print("[INFO] Тарифы FREE/PAID в Витрине уже актуальны")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    options = argv[:argv.index("--")] if "--" in argv else argv
    # Keep upstream's option abbreviations independent of the exact WSL flags.
    wsl_mode = any(option.partition("=")[0] == "--with-wsl" for option in options)
    if wsl_mode:
        parser = argparse.ArgumentParser(allow_abbrev=False)
        parser.add_argument("--with-wsl", action="store_true", help="build the Windows package with its WSL helper")
        args = parser.parse_args(argv)
    else:
        parser = argparse.ArgumentParser(description="Сборка AI Unlocker")
        parser.add_argument(
            "--portable",
            "--windows-portable",
            action="store_true",
            help="Локальная тестовая сборка в release/ для ярлыка build_rust Portable.lnk.",
        )
        parser.add_argument(
            "--allow-stale-dns-ai",
            action="store_true",
            help="Разрешить публикацию релиза, даже если адреса DNS-AI расходятся с endpoints.json.",
        )
        parser.add_argument(
            "-j",
            "--jobs",
            type=int,
            default=None,
            help="Ограничение параллельных заданий rustc на платформу (по умолчанию авто).",
        )
        args = parser.parse_args(argv)

    # Set correct working directory to where this script is located
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    t_total_start = time.monotonic()
    print("[INFO] Starting build process...")
    if not wsl_mode:
        sync_tariffs_to_vitrina()

    VERSION = "2.37.0.5"
    version = VERSION
    cargo_version = ".".join(version.split("_")[0].split(".")[:3])
    print(f"[INFO] Build version: {version}")

    if wsl_mode:
        try:
            return build_windows_wsl_bundle(version, cargo_version)
        except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
            print(f"[ОШИБКА] Сборка пакета Windows с WSL завершилась с ошибкой: {error}")
            return 1

    dns_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    dns_future = dns_pool.submit(check_dns_ai_endpoints)

    try:
        # 1. Sync the version in Cargo.toml so env!("CARGO_PKG_VERSION") matches this build.
        with open("Cargo.toml", 'r', encoding='utf-8') as f:
            cargo_content = f.read()
        synced = re.sub(r'^version\s*=\s*"[^"]*"', f'version = "{cargo_version}"', cargo_content,
                        count=1, flags=re.MULTILINE)
        if synced != cargo_content:
            with open("Cargo.toml", 'w', encoding='utf-8') as f:
                f.write(synced)

        # 2. Build setup.
        print("[INFO] Быстрая тестовая компиляция..." if args.portable
              else "[INFO] Запуск параллельной компиляции (Release mode, BelowNormal)...")
        installer_compiler = None if args.portable else find_iscc()
        cargo_env = os.environ.copy()
        cargo_env["AG_FULL_VERSION"] = version
        home = os.path.expanduser("~")
        cargo_home = os.environ.get("CARGO_HOME") or os.path.join(home, ".cargo")
        cargo_env.pop("RUSTFLAGS", None)
        win_flags = (
            config_rustflags("x86_64-pc-windows-msvc")
            + remap_prefix_flags(home, os.getcwd(), cargo_home)
        )
        lld_link = None if args.portable else find_lld_link()
        if lld_link:
            win_flags.extend(["-C", f"linker={lld_link}"])
        cargo_env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(win_flags)

        cpu_count = os.cpu_count() or 8
        if args.portable:
            win_jobs = args.jobs or max(2, cpu_count - 2)
        else:
            parallel_jobs = args.jobs or max(2, min(4, (cpu_count - 2) // 2))
            win_jobs = parallel_jobs
        cargo_env["CARGO_BUILD_JOBS"] = str(win_jobs)

        cargo_env.pop("AG_WSL_HELPER_SHA256", None)

        # Named explicitly so that a CARGO_TARGET_DIR in the environment is ignored:
        # the prune below deletes every unit this build did not use, which in a
        # directory shared with other projects would be all of theirs.
        target_dir = os.path.abspath("target")
        release_dir = os.path.abspath("release")
        os.makedirs(release_dir, exist_ok=True)
        _cleanup_orphaned_staging(target_dir)

        if args.portable:
            command = ["cargo", "build", "--bin", "ag_unlocker", "--target-dir", target_dir]
            build = cargo_build(command, env=cargo_env)
            built_exe = build.executables.get("ag_unlocker")
            if not built_exe or not os.path.isfile(built_exe):
                raise RuntimeError("cargo не сообщил, где собранный exe")
            _report_dns_ai_check(dns_future.result(), args.allow_stale_dns_ai, require_fresh=False)
            portable_path = os.path.join(release_dir, f"AG_{version}_portable.exe")
            publish_windows_exe(built_exe, portable_path)
            print(f"Переносимая сборка Windows: {portable_path}")
            return 0

        distro = find_wsl_distro()
        timings = {}
        wsl_logs = []
        out_path = os.path.join(release_dir, installer_filename(version))

        with tempfile.TemporaryDirectory(prefix="ag-packages-", dir=target_dir) as staging:
            def run_windows():
                t0 = time.monotonic()
                command = ["cargo", "build", "--bin", "ag_unlocker", "--target-dir", target_dir, "--release"]
                build_res = cargo_build(command, env=cargo_env)
                built_exe = build_res.executables.get("ag_unlocker")
                if not built_exe or not os.path.isfile(built_exe):
                    raise RuntimeError("cargo не сообщил, где собранный exe")
                check_shipped_binary(built_exe, [home + "\\", "\\.cargo\\registry"], windows=True)
                payload = built_exe
                if UPX_ENABLED:
                    payload = os.path.join(staging, "ag_unlocker.exe")
                    shutil.copy2(built_exe, payload)
                    compress_exe_inplace(payload)
                win_pkg = os.path.join(staging, installer_filename(version))
                build_windows_installer(installer_compiler, payload, version, win_pkg)
                timings["windows"] = time.monotonic() - t0
                return build_res, win_pkg

            def run_wsl():
                if not distro:
                    _log("[i] Linux/macOS-сборки пропущены: не найден WSL-дистрибутив с cargo.", wsl_logs)
                    return None, None
                linux_pkg = build_linux_bundle(
                    version, staging, distro=distro, jobs=parallel_jobs,
                    defer_prune=True, log_list=wsl_logs, timings=timings,
                )
                macos_pkg = build_macos_bundle(
                    version, staging, distro=distro, jobs=parallel_jobs,
                    defer_prune=True, log_list=wsl_logs, timings=timings,
                )
                return linux_pkg, macos_pkg

            if distro:
                print(f"[INFO] WSL ({distro}, Linux -> macOS) запущен параллельно с Windows "
                      f"(CARGO_BUILD_JOBS={parallel_jobs} на ветку, BelowNormal)...")
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                win_future = pool.submit(run_windows)
                wsl_future = pool.submit(run_wsl)
                build, windows_package = win_future.result()
                linux_package, macos_package = wsl_future.result()

            if wsl_logs:
                print()
                print("\n".join(wsl_logs))

            if distro and linux_package and macos_package:
                repo_wsl = _win_to_wsl_path(os.getcwd())
                pruned = _wsl_run(
                    distro,
                    'T="%s"; python3 -B -c "import sys; sys.path.insert(0, sys.argv[1]); '
                    'import build_rust; build_rust.prune_wsl_caches(sys.argv[2], '
                    '[\'messages-linux.json\', \'messages-macos.json\'])" "%s" "$T"'
                    % (WSL_CACHE, repo_wsl),
                )
                said = (pruned.stdout or "").strip().splitlines()
                if pruned.returncode == 0 and said:
                    print("\n".join(said))
                elif pruned.returncode != 0:
                    print("[i] Кэш WSL-сборки не почищен (нужен python3 в WSL): %s"
                          % (said[-1] if said else "нет ответа"))

            if not linux_package or not macos_package:
                raise RuntimeError("Нужны установщики для Windows, Linux и macOS. Проверьте вывод WSL.")

            _report_dns_ai_check(dns_future.result(), args.allow_stale_dns_ai, require_fresh=True)

            for package in (windows_package, linux_package, macos_package):
                destination = os.path.join(release_dir, os.path.basename(package))
                publish_windows_exe(package, destination)
                print(f"Установщик: {destination}")

        # Provenance record. Written after compression so the hash is of the file
        # that actually ships.
        token = release_token(cargo_version)
        ledger = record_canary(version, token, out_path)
        print(f"\n[i] Канарейка релиза: {token}")
        print(f"    Записано в {ledger}. Проверить любой файл/бинарник:")
        print(f"    python tools\\canary_check.py <путь>")

        # The exe is in release\; only now is it known what the cache must keep.
        print()
        print_prune("Windows", target_dir, prune_release_cache(target_dir, build, whole_dir=False))

        removed, freed = prune_old_releases("release", version)
        if removed:
            print(f"[INFO] release\\: удалены сборки прошлых версий ({removed} шт., {_mb(freed)}).")
        freed = prune_dev_cache(target_dir, os.path.join(target_dir, "release"))
        if freed:
            print(f"[INFO] target\\ (cargo test, rust-analyzer): удалено {_mb(freed)} того, "
                  f"что не использовалось {DEV_CACHE_KEEP_DAYS} дней.")

        total_elapsed = time.monotonic() - t_total_start
        parts = []
        if "windows" in timings:
            parts.append(f"Windows {timings['windows']:.1f}с")
        if "linux" in timings:
            parts.append(f"Linux {timings['linux']:.1f}с")
        if "macos" in timings:
            parts.append(f"macOS {timings['macos']:.1f}с")
        parts.append(f"всего {total_elapsed:.1f}с")
        print(f"[INFO] Время сборки: {' | '.join(parts)}")

        return 0

    except subprocess.CalledProcessError as e:
        # No cache is pruned after a failed build: see "Build caches" above.
        print(f"\n[ОШИБКА] Сборка завершилась с ошибкой: {e}")
        return 1
    except Exception as e:
        print(f"\n[ОШИБКА] Непредвиденная ошибка сборки: {e}")
        return 1
    finally:
        dns_pool.shutdown(wait=False)

if __name__ == "__main__":
    sys.exit(main())

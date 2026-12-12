"""Malicious packages, secrets, browser extensions, startup items and disk space: all against
folders in tmp_path and a fake computer, never the real one or the network."""
from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import sys
import time
from pathlib import Path

import pytest

from device_check import helpers, platforms
from device_check.config import Config
from device_check.models import SettingCheck, Severity
from device_check.runner import Result
from device_check.service import Service
from device_check.sources import disk as disk_mod
from device_check.sources.disk import DiskSource, human, parse_docker_size
from device_check.sources.startup import StartupSource
from device_check.sweep import SweepResult, extensions, packages
from device_check.sweep.secrets import Secrets, find_secrets, ssh_key_encrypted
from device_check.sweep.walk import is_env_file, walk

# Fake tokens are put together at run time, so this file doesn't trip secret scanners.
AWS = "AKIA" + "ABCDEFGHIJ234567"
GITHUB = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
STRIPE = "sk" + "_live_" + "Zx9" * 8
ANTHROPIC = "sk-" + "ant-" + "api03-" + "Q" * 40


class Machine:
    """A fake computer: maps the start of a command to what it prints."""

    def __init__(self, answers=None, tools=()):
        self.answers = {tuple(k): v for k, v in (answers or {}).items()}
        self.tools = set(tools)
        self.calls, self.spawned = [], []

    def which(self, name):
        return name if name in self.tools else None

    def run(self, argv, timeout=120, env=None):
        self.calls.append(list(argv))
        if list(argv[1:3]) == ["-m", "device_check.helpers"]:       # run our own helper in-process
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = helpers.main(list(argv[3:]))
            return Result(code, out.getvalue(), err.getvalue())
        for key, res in self.answers.items():
            if tuple(argv[:len(key)]) == key:
                return res if isinstance(res, Result) else Result(0, res)
        return Result(127, "", "not found")

    def spawn(self, argv, env=None):
        self.spawned.append(list(argv))
        return True


def write(path: Path, text: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# ---- folder walk -------------------------------------------------------------
def test_walk_finds_lockfiles_venvs_env_files_and_old_node_modules(tmp_path):
    write(tmp_path / "code/app/package-lock.json", "{}")
    write(tmp_path / "code/app/node_modules/dep/package-lock.json", "{}")    # inside node_modules: not a project
    write(tmp_path / "code/app/.env", "X=1")
    write(tmp_path / "code/app/.env.example", "X=")
    write(tmp_path / "code/app/.env.production", "X=1")
    write(tmp_path / "code/api/.venv/pyvenv.cfg", "home = /usr")
    write(tmp_path / "code/api/.venv/lib/python3.12/site-packages/x/uv.lock", "")  # inside a venv: not walked
    write(tmp_path / "code/api/uv.lock", "")
    write(tmp_path / ".cache/thing/yarn.lock", "")                              # dot-folders skipped
    write(tmp_path / "Library/Caches/proj/yarn.lock", "")                      # Library skipped
    found = walk([tmp_path])
    rel = lambda ps: sorted(p.relative_to(tmp_path).as_posix() for p in ps)
    assert rel(found.lockfiles) == ["code/api/uv.lock", "code/app/package-lock.json"]
    assert rel(found.venvs) == ["code/api/.venv"]
    assert rel(found.node_modules) == ["code/app/node_modules"]
    assert rel(found.env_files) == ["code/app/.env", "code/app/.env.production"]
    assert found.complete


def test_walk_stops_at_its_budget_and_says_so(tmp_path):
    for i in range(5):
        (tmp_path / f"d{i}").mkdir()
    found = walk([tmp_path], max_folders=2)
    assert not found.complete and found.folders == 2


def test_env_file_names():
    assert is_env_file(".env") and is_env_file(".env.local") and is_env_file(".env.production")
    assert not any(is_env_file(n) for n in (".env.example", ".env.sample", ".env.local.template", ".envrc", "env"))


# ---- package lists -------------------------------------------------------------
def test_lockfile_parsers_skip_private_registries_folders_and_git(tmp_path):
    inv = packages.Inventory()
    proj = tmp_path / "web"
    packages.npm_lock(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "web"},
        "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
        "node_modules/@acme/ui": {"version": "1.0.0", "resolved": "https://npm.acme.internal/@acme/ui-1.0.0.tgz"},
        "node_modules/local": {"link": True, "resolved": "../local"},
    }}), inv, proj)
    packages.npm_lock(json.dumps({"lockfileVersion": 1, "dependencies": {
        "left-pad": {"version": "1.3.0", "dependencies": {"tiny": {"version": "0.0.1"}}}}}), inv, proj)
    packages.yarn_lock('"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.24.0"\n  resolved "https://registry.yarnpkg.com/x"\n\n'
                       '"ws@npm:^8.0.0":\n  version: 8.16.0\n\n"web@workspace:.":\n  version: 0.0.0-use.local\n', inv, proj)
    packages.pnpm_lock("lockfileVersion: '9.0'\n\npackages:\n\n  '@types/node@20.11.0':\n    resolution: {}\n"
                       "  chalk@5.3.0:\n    resolution: {}\n\nsnapshots:\n\n  /debug@4.3.4(supports-color@8.1.1):\n", inv, proj)
    packages.toml_packages('[[package]]\nname = "Requests"\nversion = "2.31.0"\n\n'
                           '[[package]]\nname = "internal-lib"\nversion = "1.0"\n\n[package.source]\ntype = "legacy"\n\n'
                           '[[package]]\nname = "myapp"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
                           '[[package]]\nname = "idna"\nversion = "3.6"\nsource = { registry = "https://pypi.org/simple" }\n',
                           inv, proj)
    packages.pipfile_lock(json.dumps({"default": {"Django": {"version": "==5.0.1"}}, "develop": {"pytest": {"version": "==8.0.0"}}}),
                          inv, proj)
    venv = tmp_path / "api/.venv"
    (venv / "lib/python3.12/site-packages/urllib3-2.2.0.dist-info").mkdir(parents=True)
    write(venv / "lib/python3.12/site-packages/mypkg-0.1.dist-info/direct_url.json", "{}")
    packages.venv_packages(venv, inv)

    got = {(p.ecosystem, p.name, p.version) for p in inv.where}
    assert got == {("npm", "lodash", "4.17.21"), ("npm", "left-pad", "1.3.0"), ("npm", "tiny", "0.0.1"),
                   ("npm", "@babel/core", "7.24.0"), ("npm", "ws", "8.16.0"), ("npm", "@types/node", "20.11.0"),
                   ("npm", "chalk", "5.3.0"), ("npm", "debug", "4.3.4"),
                   ("PyPI", "requests", "2.31.0"), ("PyPI", "idna", "3.6"), ("PyPI", "django", "5.0.1"),
                   ("PyPI", "pytest", "8.0.0"), ("PyPI", "urllib3", "2.2.0")}
    assert inv.skipped_private == 4          # @acme/ui, internal-lib, editable myapp, mypkg from a folder
    assert inv.venvs == 1 and str(venv) in inv.projects


def test_malicious_lookup_keeps_only_mal_ids_caches_answers_and_reports_where(tmp_path):
    sent = []

    def post(body):
        sent.append(body)
        return {"results": [{"vulns": [{"id": "MAL-2025-1234"}, {"id": "GHSA-xxxx"}]} if q["package"]["name"] == "evil"
                            else {"vulns": [{"id": "GHSA-yyyy"}]} for q in body["queries"]]}
    lookup = packages.MaliciousLookup(tmp_path, post=post)
    inv = packages.Inventory()
    for proj in ("a", "b"):
        inv.add(packages.Pkg("npm", "evil", "1.0.0"), tmp_path / proj)
    inv.add(packages.Pkg("npm", "lodash", "4.17.21"), tmp_path / "a")
    out = packages.checks(inv, lookup, home=tmp_path)
    assert [c.id for c in out] == ["malicious:npm:evil@1.0.0"]
    c = out[0]
    assert c.status == "fail" and c.severity == Severity.critical and c.area == "packages"
    assert "MAL-2025-1234" in c.found and "GHSA" not in c.found and "~/a, ~/b".replace("/", os.sep) in c.found
    assert c.open == str(tmp_path / "a")
    # only names, versions and ecosystems are sent: no paths
    assert sent[0]["queries"][0] == {"package": {"name": "lodash", "ecosystem": "npm"}, "version": "4.17.21"} or \
        sent[0]["queries"][0]["package"]["name"] == "evil"
    assert str(tmp_path) not in json.dumps(sent)
    # the next scan within a few hours asks nothing
    packages.checks(inv, lookup, home=tmp_path)
    assert len(sent) == 1


# ---- secrets -------------------------------------------------------------------
def test_find_secrets_keeps_only_the_kind_and_last_four():
    text = f"AWS={AWS}\ntoken {GITHUB}\nkey={ANTHROPIC}\nagain {AWS}\nnot a key: sk-short"
    found = find_secrets(text)
    assert sorted(found) == sorted([("AWS access key", AWS[-4:]), ("GitHub token", GITHUB[-4:]),
                                    ("Anthropic key", ANTHROPIC[-4:])])        # once each, not also as OpenAI


def openssh_key(cipher: bytes) -> str:
    import base64
    raw = b"openssh-key-v1\x00" + len(cipher).to_bytes(4, "big") + cipher + b"\x00" * 20
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(raw).decode() + "\n-----END OPENSSH PRIVATE KEY-----\n"


def test_ssh_key_passphrase_detection():
    assert ssh_key_encrypted(openssh_key(b"none")) is False
    assert ssh_key_encrypted(openssh_key(b"aes256-ctr")) is True
    assert ssh_key_encrypted("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n") is True
    assert ssh_key_encrypted("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n") is False
    assert ssh_key_encrypted("hello") is None


def test_secrets_report_without_ever_showing_a_value(tmp_path):
    home = tmp_path / "home"
    tracked = write(home / "code/leaky/.env", f"AWS_ACCESS_KEY_ID={AWS}\n")
    loose = write(home / "code/loose/.env", f"GH={GITHUB}\n")
    safe = write(home / "code/safe/.env", f"STRIPE={STRIPE}\n")
    plain = write(home / "code/plain/.env", "DEBUG=1\n")                      # untracked but nothing secret
    write(home / ".zsh_history", f": 1:0;curl -H 'Authorization: {STRIPE}' https://api.example\nls\n")
    write(home / ".npmrc", "//registry.npmjs.org/:_authToken=abc123\n")
    write(home / ".pypirc", "[pypi]\nusername = __token__\npassword = ${PYPI_TOKEN}\n")
    write(home / ".aws/credentials", f"[default]\naws_access_key_id = {AWS}\naws_secret_access_key = x\n")
    write(home / ".config/gh/hosts.yml", "github.com:\n    oauth_token: gho_x\n")
    write(home / ".ssh/id_ed25519", openssh_key(b"none"))
    write(home / ".ssh/id_ed25519.pub", "ssh-ed25519 AAAA")
    write(home / ".ssh/work", openssh_key(b"aes256-ctr"))
    git = lambda folder, sub, ok: (("git", "-C", str(folder), sub), Result(0 if ok else 1, "true\n" if sub == "rev-parse" else ""))
    m = Machine(dict([git(tracked.parent, "rev-parse", True), git(tracked.parent, "ls-files", True),
                      git(loose.parent, "rev-parse", True), git(loose.parent, "ls-files", False),
                      git(loose.parent, "check-ignore", False),
                      git(safe.parent, "rev-parse", True), git(safe.parent, "ls-files", False),
                      git(safe.parent, "check-ignore", True),
                      git(plain.parent, "rev-parse", True), git(plain.parent, "ls-files", False),
                      git(plain.parent, "check-ignore", False)]), tools={"git"})
    results = Secrets(m, home).run([tracked, loose, safe, plain])
    by_title = {c.title.replace(os.sep, "/"): c for c in results}
    assert list(by_title) == ["~/.zsh_history", "~/code/leaky/.env",                               # fail first
                              "~/.aws/credentials", "~/.config/gh/hosts.yml", "~/.npmrc", "~/.ssh/id_ed25519",
                              "~/code/loose/.env"]
    leak = by_title["~/code/leaky/.env"]
    assert leak.status == "fail" and leak.severity == Severity.high and AWS[-4:] in leak.found
    assert "git rm --cached .env" in leak.how and "AWS console" in leak.how
    assert by_title["~/code/loose/.env"].status == "warn"
    assert by_title["~/.zsh_history"].status == "fail" and "Stripe live key" in by_title["~/.zsh_history"].found
    assert by_title["~/.ssh/id_ed25519"].terminal.startswith("ssh-keygen -p -f ")
    assert by_title["~/.config/gh/hosts.yml"].terminal == "gh auth logout && gh auth login"
    everything = json.dumps([c.model_dump(mode="json") for c in results])
    for secret in (AWS, GITHUB, STRIPE, "abc123"):
        assert secret not in everything


# ---- browser extensions -----------------------------------------------------------
STORE = "https://clients2.google.com/service/update2/crx"


def chromium_ext(profile: Path, ext_id: str, manifest: dict, **meta) -> dict:
    folder = profile / "Extensions" / ext_id / "1.0_0"
    write(folder / "manifest.json", json.dumps({"version": "1.0", **manifest}))
    return {"path": f"{ext_id}/1.0_0", **meta}


def test_extensions_are_judged_by_where_they_came_from_and_what_they_can_do(tmp_path, monkeypatch):
    chrome, firefox = tmp_path / "Chrome", tmp_path / "Firefox"
    p = chrome / "Default"
    settings = {
        "aaa": chromium_ext(p, "aaa", {"name": "Notes", "permissions": ["storage"], "update_url": STORE}, location=1),
        "bbb": chromium_ext(p, "bbb", {"name": "__MSG_name__", "default_locale": "en", "permissions": ["cookies"],
                                       "host_permissions": ["<all_urls>"]}, location=4),
        "ccc": chromium_ext(p, "ccc", {"name": "Company SSO", "host_permissions": ["<all_urls>"]}, location=7),
        "ddd": chromium_ext(p, "ddd", {"name": "Built in", "update_url": STORE}, location=5),
        "eee": chromium_ext(p, "eee", {"name": "Switched off", "update_url": STORE}, location=1, state=0),
        "fff": chromium_ext(p, "fff", {"name": "Reader", "content_scripts": [{"matches": ["https://*/*"]}],
                                       "update_url": STORE}, location=1),
    }
    write(p / "Extensions/bbb/1.0_0/_locales/en/messages.json", json.dumps({"name": {"message": "Coupon Helper"}}))
    write(p / "Secure Preferences", json.dumps({"extensions": {"settings": settings}}))
    write(firefox / "abc.default/extensions.json", json.dumps({"addons": [
        {"id": "ublock@x", "type": "extension", "active": True, "location": "app-profile", "version": "1.5",
         "signedState": 2, "defaultLocale": {"name": "uBlock"}, "userPermissions": {"origins": ["<all_urls>"]}},
        {"id": "side@x", "type": "extension", "active": True, "location": "app-system-share", "version": "2",
         "defaultLocale": {"name": "Sideloaded"}},
        {"id": "theme@x", "type": "theme", "active": True, "location": "app-profile"}]}))
    monkeypatch.setattr(extensions, "browsers", lambda: [
        {"kind": "chromium", "name": "Google Chrome", "root": chrome, "scheme": "chrome", "open": ["chrome"]},
        {"kind": "firefox", "name": "Firefox", "root": firefox, "open": ["firefox", "-new-tab"]}])
    results = extensions.run()
    got = {c.title: (c.status, c.severity.value) for c in results}
    assert got == {"Coupon Helper": ("fail", "high"), "Sideloaded": ("warn", "medium"), "Reader": ("warn", "low"),
                   "uBlock": ("warn", "low"), "Company SSO": ("pass", "low"), "Notes": ("pass", "low")}
    assert [c.title for c in results][:2] == ["Coupon Helper", "Sideloaded"]
    coupon = next(c for c in results if c.title == "Coupon Helper")
    assert "unpacked" in coupon.found and "read your cookies" in coupon.found
    assert coupon.open_argv == ["chrome", "chrome://extensions/?id=bbb"] and coupon.area == "extensions"
    assert "organisation" in next(c for c in results if c.title == "Company SSO").found


def test_extensions_say_when_the_system_blocks_reading_them(tmp_path, monkeypatch):
    monkeypatch.setattr(extensions, "browsers", lambda: [
        {"kind": "chromium", "name": "Google Chrome", "root": tmp_path, "scheme": "chrome", "open": ["chrome"]}])

    def blocked(b):
        raise PermissionError("Operation not permitted")
    monkeypatch.setattr(extensions, "chromium_profiles", blocked)
    [c] = extensions.run()
    assert c.status == "unknown" and "Full Disk Access" in c.how


# ---- startup items -----------------------------------------------------------------
def launch_plist(folder: Path, label: str, program: str, **extra) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{label}.plist").write_bytes(plistlib.dumps({"Label": label, "ProgramArguments": [program], **extra}))


@pytest.mark.skipif(sys.platform == "win32", reason="acts out macOS or Linux, whose paths Windows reads differently")
def test_mac_startup_items(tmp_path):
    agents = tmp_path / "LaunchAgents"
    app = write(tmp_path / "Apps/Zoomish.app/Contents/MacOS/helper", "#!/bin/sh")
    launch_plist(agents, "com.apple.thing", "/System/x")
    launch_plist(agents, "us.zoomish.updater", str(app))
    launch_plist(agents, "com.example.gone", str(tmp_path / "missing/gone-helper"))
    launch_plist(agents, "homebrew.mxcl.mysql", "/opt/homebrew/opt/mysql/bin/mysqld_safe")
    launch_plist(agents, "com.example.off", str(app))
    launch_plist(agents, "com.example.offinplist", str(app), Disabled=True)
    m = Machine({("launchctl", "print-disabled"): '\tdisabled services = {\n\t\t"com.example.off" => disabled\n\t}\n',
                 ("codesign",): Result(0, "", "Authority=Developer ID Application: Zoomish Inc (ABC123)\n")})
    src = StartupSource(m, "mac", home=tmp_path, roots={"mac": [(agents, "user")]})
    items = {i.name: i for i in src.collect()}
    assert set(items) == {"Zoomish", "gone-helper", "mysql (Homebrew service)"}
    assert items["Zoomish"].managed_by == "Zoomish Inc" and items["Zoomish"].meta["flag"] == ""
    gone = items["gone-helper"]
    assert gone.meta["flag"] == "missing" and gone.meta["remove_label"] == "Move to Trash"
    cmd, undo, preview, _ = src.uninstall_for(gone)
    assert cmd[1:4] == ["-m", "device_check.helpers", "trash"] and undo is None and "Trash" in preview
    assert src.undo_after_uninstall(gone, "/Users/x/.Trash/com.example.gone.plist\n")[-2:] == [
        "/Users/x/.Trash/com.example.gone.plist", gone.meta["plist"]]
    cmd, undo, _, _ = src.uninstall_for(items["mysql (Homebrew service)"])
    assert (cmd, undo) == (["brew", "services", "stop", "mysql"], ["brew", "services", "start", "mysql"])
    cmd, undo, _, _ = src.uninstall_for(items["Zoomish"])
    assert cmd[:2] == ["sh", "-c"] and "launchctl disable" in cmd[2] and cmd[-1].endswith("/us.zoomish.updater")
    assert "launchctl enable" in undo[2]
    assert src.current_version(items["Zoomish"]) == "on"


def test_mac_system_daemons_need_admin_rights(tmp_path):
    daemons = tmp_path / "LaunchDaemons"
    prog = write(tmp_path / "bin/vpnd", "")
    launch_plist(daemons, "com.vpn.daemon", str(prog))
    m = Machine({("codesign",): Result(1, "", "code object is not signed at all\n")})
    src = StartupSource(m, "mac", home=tmp_path, roots={"mac": [(daemons, "system")]})
    [item] = src.collect()
    assert item.meta["flag"] == "unsigned" and item.managed_by == "Not signed"
    assert item.meta["remove_label"] == "Turn off"           # not in the person's own folder: never trashed
    cmd, undo, preview, _ = src.uninstall_for(item)
    assert cmd[:2] == ["sudo", "-n"] and undo[:2] == ["sudo", "-n"] and "admin password" in preview


def test_windows_startup_items_use_task_managers_switch(tmp_path):
    entries = [
        {"scope": "user", "kind": "run", "approved_key": "HKCU:\\X\\Run", "name": "Bob's Sync", "command": '"C:\\B\\sync.exe" -bg',
         "exe": "C:\\B\\sync.exe", "exists": True, "publisher": "Bob Corp", "approved": None},
        {"scope": "machine", "kind": "run", "approved_key": "HKLM:\\X\\Run", "name": "Off", "command": "off.exe",
         "exe": "off.exe", "exists": True, "publisher": "", "approved": 3},
        {"scope": "user", "kind": "folder", "approved_key": "HKCU:\\X\\StartupFolder", "name": "Tool.lnk",
         "command": "C:\\S\\Tool.lnk", "exe": "C:\\T\\tool.exe", "exists": True, "publisher": "NOTSIGNED", "approved": 2},
        {"scope": "machine", "kind": "run", "approved_key": "HKLM:\\X\\Run", "name": "SecurityHealth",
         "command": "C:\\Windows\\system32\\SecurityHealthSystray.exe", "exe": "C:\\Windows\\system32\\SecurityHealthSystray.exe",
         "exists": True, "publisher": "Microsoft Windows", "approved": None},
        {"scope": "user", "kind": "run", "approved_key": "HKCU:\\X\\Run", "name": "Mystery", "command": "m.exe",
         "exe": "C:\\M\\m.exe", "exists": True, "publisher": "", "approved": None},       # signature lookup failed
    ]
    m = Machine({("powershell",): json.dumps(entries)})
    src = StartupSource(m, "windows", home=tmp_path)
    items = {i.name: i for i in src.collect()}
    assert set(items) == {"Bob's Sync", "Tool", "Mystery"}                    # not Windows' own SecurityHealth
    assert items["Tool"].meta["flag"] == "unsigned" and items["Tool"].managed_by == "Not signed"
    assert items["Mystery"].meta["flag"] == "" and items["Mystery"].managed_by == ""     # unknown isn't unsigned
    cmd, undo, _, _ = src.uninstall_for(items["Bob's Sync"])
    assert "-Name 'Bob''s Sync'" in cmd[-1] and "([byte[]](3," in cmd[-1] and "([byte[]](2," in undo[-1]
    assert "Test-Path $p" in cmd[-1]                          # never recreate (and wipe) an existing key
    assert src.current_version(items["Bob's Sync"]) == "on"


@pytest.mark.skipif(sys.platform == "win32", reason="acts out macOS or Linux, whose paths Windows reads differently")
def test_linux_autostart_turn_off_and_back_on(tmp_path, monkeypatch):
    config = tmp_path / "config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    system, user = tmp_path / "etc/xdg/autostart", config / "autostart"
    write(system / "a.desktop", "[Desktop Entry]\nName=Alpha\nExec=/usr/bin/alpha --tray\n")
    write(system / "b.desktop", "[Desktop Entry]\nName=Beta\nExec=beta\n")
    write(user / "b.desktop", "[Desktop Entry]\nName=Beta\nExec=beta\nHidden=true\n")          # already off
    write(user / "c.desktop", "[Desktop Entry]\nName=Gamma\nExec=gamma\nX-GNOME-Autostart-enabled=false\n")
    write(user / "d.desktop", f"[Desktop Entry]\nName=Delta\nExec={tmp_path}/gone/delta\n")
    m = Machine()
    src = StartupSource(m, "linux", home=tmp_path, roots={"linux_user": user, "linux_system": [system]})
    items = {i.name: i for i in src.collect()}
    assert set(items) == {"Alpha", "Delta"}
    assert items["Alpha"].managed_by == "System" and items["Delta"].meta["flag"] == "missing"
    alpha = items["Alpha"]
    cmd, undo, _, _ = src.uninstall_for(alpha)
    assert m.run(cmd).ok
    assert "Hidden=true" in (user / "a.desktop").read_text()
    assert (system / "a.desktop").read_text().count("Hidden") == 0       # the system's file is left alone
    assert src.current_version(alpha) is None
    assert m.run(undo).ok
    assert not (user / "a.desktop").exists() and src.current_version(alpha) == "on"
    # a person's own entry is edited in place, and Undo removes the Hidden line again
    delta = items["Delta"]
    cmd, undo, _, _ = src.uninstall_for(delta)
    m.run(cmd)
    assert src.current_version(delta) is None
    m.run(undo)
    assert src.current_version(delta) == "on" and "Hidden" not in (user / "d.desktop").read_text()


# ---- disk space ----------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="acts out macOS or Linux, whose paths Windows reads differently")
def test_disk_space_lists_big_caches_and_old_node_modules(tmp_path):
    brew, npm = tmp_path / "brew-cache", tmp_path / "npm"
    (npm / "_cacache").mkdir(parents=True)
    brew.mkdir()
    derived = tmp_path / "home/Library/Developer/Xcode/DerivedData"
    derived.mkdir(parents=True)
    old, new = tmp_path / "home/code/old", tmp_path / "home/code/new"
    for proj in (old, new):
        write(proj / "package.json", "{}")
        (proj / "node_modules").mkdir()
    long_ago = time.time() - 200 * 86400
    os.utime(old / "package.json", (long_ago, long_ago))
    os.utime(old / "node_modules", (long_ago, long_ago))
    mb = lambda n: f"{n * 1024}\tpath\n"
    m = Machine({("brew", "--cache"): f"{brew}\n", ("npm", "config", "get", "cache"): f"{npm}\n",
                 ("du", "-sk", str(brew)): mb(900), ("du", "-sk", str(npm / "_cacache")): mb(20),
                 ("du", "-sk", str(derived)): mb(2048), ("du", "-sk", str(old / "node_modules")): mb(300),
                 ("du", "-sk", str(new / "node_modules")): mb(500),
                 ("docker", "system", "df"): '{"Type":"Images","Reclaimable":"5GB (50%)"}\n'
                                             '{"Type":"Build Cache","Reclaimable":"1.5GB"}\n'},
                tools={"brew", "npm", "du", "docker"})
    src = DiskSource(m, "mac", home=tmp_path / "home", node_modules=[old / "node_modules", new / "node_modules"])
    items = src.collect()
    assert [(i.name, i.installed) for i in items] == [
        ("Xcode build files (DerivedData)", "2.0 GB"), ("Docker build cache", "1.4 GB"),
        ("Homebrew downloads", "900.0 MB"), ("~/code/old/node_modules", "300.0 MB")]
    assert [i.meta["remove_label"] for i in items] == ["Move to Trash", "Clean up", "Clean up", "Move to Trash"]
    assert items[-1].meta["days"] >= 199
    brew_item = items[2]
    cmd, undo, preview, _ = src.uninstall_for(brew_item)
    assert cmd == ["brew", "cleanup", "--prune=all"] and undo is None and "900.0 MB" in preview
    assert src.is_removed(brew_item)                              # the folder stays, but it's been cleaned
    cmd, undo, _, _ = src.uninstall_for(items[-1])
    assert cmd == [sys.executable, "-m", "device_check.helpers", "trash", str(old / "node_modules")]
    assert src.undo_after_uninstall(items[-1], "/t/.Trash/node_modules\n")[-2:] == ["/t/.Trash/node_modules",
                                                                                  str(old / "node_modules")]


def test_windows_folders_go_to_the_recycle_bin(tmp_path):
    src = DiskSource(Machine(), "windows", home=tmp_path)
    item = src._item("C:\\code\\it's\\node_modules", "node_modules", 200 * 1024 * 1024,
                     {"path": "C:\\code\\it's\\node_modules", "what": "Old."})
    assert item.meta["remove_label"] == "Move to Recycle Bin"
    cmd, undo, _, _ = src.uninstall_for(item)
    assert "SendToRecycleBin" in cmd[-1] and "'C:\\code\\it''s\\node_modules'" in cmd[-1] and undo is None
    assert src.undo_after_uninstall(item, "anything") is None


def test_sizes():
    assert human(512) == "512 bytes" and human(1536) == "2 KB" and human(150 * 1024 ** 2) == "150.0 MB"
    assert parse_docker_size("1.5GB (20%)") == 1_500_000_000 and parse_docker_size("0B") == 0
    assert parse_docker_size("") == 0


# ---- the Trash helper -------------------------------------------------------------------
@pytest.mark.skipif(sys.platform == "win32", reason="acts out macOS or Linux, whose paths Windows reads differently")
def test_trash_and_restore_on_linux(tmp_path, monkeypatch):
    monkeypatch.setattr(platforms, "current", lambda: "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "share"))
    first = write(tmp_path / "proj/node_modules/x/index.js", "1").parent.parent
    dest = Path(helpers.trash(str(first)))
    assert dest == tmp_path / "share/Trash/files/node_modules" and not first.exists()
    info = (tmp_path / "share/Trash/info/node_modules.trashinfo").read_text()
    assert info.startswith("[Trash Info]\nPath=") and "proj/node_modules" in info
    write(tmp_path / "other/node_modules/y", "2")
    second = Path(helpers.trash(str(tmp_path / "other/node_modules")))
    assert second.name == "node_modules 2"                 # never overwrites what's already in the Trash
    helpers.restore(str(dest), str(first))
    assert (first / "x/index.js").read_text() == "1" and not dest.exists()
    assert not (tmp_path / "share/Trash/info/node_modules.trashinfo").exists()
    write(tmp_path / "other/node_modules/z", "")           # something new is in the way: nothing moves
    with pytest.raises(FileExistsError):
        helpers.restore(str(second), str(tmp_path / "other/node_modules"))
    assert helpers.main(["restore", str(second), str(tmp_path / "other/node_modules")]) == 1
    assert helpers.main(["nonsense"]) == 2


# ---- in the app -------------------------------------------------------------------------
class FakeSweep:
    def __init__(self, sources, checks):
        self.sources, self.checks = sources, checks

    def run(self):
        extras = [i for s in self.sources for i in s.collect()]
        return SweepResult(checks=[c.model_copy() for c in self.checks], extras=extras,
                           stats={"packages": 120, "projects": 3, "packages_checked": True, "disk_free": 10})


def test_sweep_results_flow_into_the_dashboard_and_startup_items_turn_off_and_back_on(tmp_path, monkeypatch):
    config = tmp_path / "config"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    write(config / "autostart/sync.desktop", "[Desktop Entry]\nName=Sync\nExec=sync-tool\n")
    m = Machine()
    startup = StartupSource(m, "linux", home=tmp_path, roots={"linux_user": config / "autostart", "linux_system": []})
    mal = SettingCheck(id="malicious:npm:evil@1.0.0", area="packages", title="evil 1.0.0 (npm)", status="fail",
                       severity=Severity.critical, found="Known malicious package (MAL-1).", open=str(tmp_path))
    leak = SettingCheck(id="secret:env:/x/.env", area="secrets", title="~/x/.env", status="fail",
                        severity=Severity.high, found="Committed to git.")
    alerts = []
    svc = Service(Config(data_dir=tmp_path / "data", nvd_lookup=False, eol_lookup=False), runner=m, sources=[],
                  vuln_lookup=lambda items: {}, notifier=lambda t, msg: alerts.append(msg),
                  settings_checker=lambda: [], sweep=FakeSweep([startup], [mal, leak]))
    snap = svc.run_scan("you")
    s = snap["summary"]
    assert (s["malicious"], s["secrets_to_fix"], s["startup"]) == (1, 1, 1)
    assert snap["brief"]["priorities"][0]["step"].startswith("Remove")          # malicious packages come first
    assert "malicious" in alerts[0]
    assert [c["id"] for c in snap["exposures"]] == ["malicious:npm:evil@1.0.0", "secret:env:/x/.env"]
    assert snap["sweep"]["packages"] == 120
    [extra] = snap["extras"]
    assert extra["can_uninstall"] and extra["meta"]["remove_label"] == "Turn off"

    a = svc.propose(extra["id"], "you", fix="uninstall")
    a = svc.approve(a.id, "you", wait=True)
    assert a.status.value == "done" and a.result.startswith("Turned off")
    assert "Hidden=true" in (config / "autostart/sync.desktop").read_text()
    a = svc.undo(a.id, "you", wait=True)
    assert a.status.value == "undone" and a.result == "Turned back on."
    assert "Hidden" not in (config / "autostart/sync.desktop").read_text()

    # a malicious package's folder opens; the results survive a restart
    svc.open_setting("malicious:npm:evil@1.0.0", "you")
    again = Service(Config(data_dir=tmp_path / "data", nvd_lookup=False, eol_lookup=False), runner=Machine(),
                    sources=[], vuln_lookup=lambda items: {}, notifier=lambda t, msg: None,
                    settings_checker=lambda: [], sweep=FakeSweep([], []))
    assert [c.id for c in again.exposures] == ["malicious:npm:evil@1.0.0", "secret:env:/x/.env"]
    assert [i.name for i in again.extras] == ["Sync"]


def test_a_failing_sweep_doesnt_stop_the_scan(tmp_path):
    class Broken:
        sources = []

        def run(self):
            raise RuntimeError("disk on fire")
    svc = Service(Config(data_dir=tmp_path / "data", nvd_lookup=False, eol_lookup=False), runner=Machine(),
                  sources=[], vuln_lookup=lambda items: {}, notifier=lambda t, m: None,
                  settings_checker=lambda: [], sweep=Broken())
    snap = svc.run_scan("you")
    assert snap["last_scan"] and any("disk on fire" in v for v in snap["errors"].values())

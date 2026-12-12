"""Secrets left where they shouldn't be: .env files committed to git, keys and tokens in
plain-text config files and shell history, and SSH keys without a passphrase.

Only well-known token formats are matched, so ordinary text isn't flagged. Secret values are
never shown, saved or sent anywhere: results keep the kind of secret and its last 4 characters."""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from ..models import SettingCheck, Severity
from ..runner import Runner

# Well-known formats only: each has a fixed prefix, so a match is almost certainly a real secret.
PATTERNS = {
    "AWS access key": re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    "GitHub token": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "GitLab token": re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"),
    "Slack token": re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b"),
    "Stripe live key": re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
    "OpenAI key": re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{32,})\b"),
    "Anthropic key": re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{32,})\b"),
    "Google API key": re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    "npm token": re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"),
    "PyPI token": re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b"),
    "SendGrid key": re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"),
    "Private key": re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)"),
}
WHERE_TO_CHANGE = {
    "AWS access key": "the AWS console (IAM > Security credentials)", "GitHub token": "github.com/settings/tokens",
    "GitLab token": "GitLab > Preferences > Access tokens", "Slack token": "api.slack.com/apps",
    "Stripe live key": "the Stripe dashboard (Developers > API keys)", "OpenAI key": "platform.openai.com/api-keys",
    "Anthropic key": "console.anthropic.com", "Google API key": "the Google Cloud console (APIs & Services > Credentials)",
    "npm token": "npmjs.com > Access Tokens", "PyPI token": "pypi.org > Account settings > API tokens",
    "SendGrid key": "SendGrid > Settings > API Keys",
}
ANTHROPIC_FIRST = ("Anthropic key", "OpenAI key")      # sk-ant-… also looks like an OpenAI key
HISTORY_FILES = [".zsh_history", ".bash_history", ".local/share/fish/fish_history", ".python_history",
                 "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"]
MAX_READ = 20_000_000


def find_secrets(text: str) -> list[tuple[str, str]]:
    """[(kind, last 4 characters)], each secret once."""
    found: dict[str, tuple[str, str]] = {}
    for kind, rx in PATTERNS.items():
        for m in rx.finditer(text):
            value = m.group(1)
            if kind == "OpenAI key" and value.startswith("sk-ant-"):
                continue
            found.setdefault(value, (kind, "" if kind == "Private key" else value[-4:]))
    return list(found.values())


def describe(secrets: list[tuple[str, str]], n: int = 4) -> str:
    parts = [f"{kind} ending …{tail}" if tail else kind for kind, tail in secrets[:n]]
    return ", ".join(parts) + (f" and {len(secrets) - n} more" if len(secrets) > n else "")


def where_to_change(secrets: list[tuple[str, str]]) -> str:
    places = []
    for kind, _ in secrets:
        place = WHERE_TO_CHANGE.get(kind)
        if place and place not in places:
            places.append(place)
    return f" Change them at {', '.join(places)}." if places else ""


def ssh_key_encrypted(text: str) -> bool | None:
    """True when the private key has a passphrase, False when not, None if it's not a key we know."""
    if "ENCRYPTED" in text.split("\n", 3)[0] + text[:300]:
        return True                       # PEM: Proc-Type: 4,ENCRYPTED or BEGIN ENCRYPTED PRIVATE KEY
    m = re.search(r"-----BEGIN OPENSSH PRIVATE KEY-----\s*(.+?)\s*-----END", text, re.S)
    if m:
        try:
            raw = base64.b64decode("".join(m.group(1).split()))
        except ValueError:
            return None
        if not raw.startswith(b"openssh-key-v1\x00"):
            return None
        n = int.from_bytes(raw[15:19], "big")
        return raw[19:19 + n] != b"none"
    if re.search(r"-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----", text):
        return False
    return None


class Secrets:
    def __init__(self, runner: Runner, home: Path | None = None):
        self.runner = runner
        self.home = home or Path.home()

    def tilde(self, path: Path) -> str:
        s = str(path)
        return "~" + s[len(str(self.home)):] if s.startswith(str(self.home)) else s

    def read(self, path: Path) -> str | None:
        try:
            if path.stat().st_size > MAX_READ:
                return None
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None

    def check(self, kind: str, path: Path, status: str, severity: Severity, found: str, why: str, how: str,
              terminal: str | None = None) -> SettingCheck:
        return SettingCheck(id=f"secret:{kind}:{path}", area="secrets", title=self.tilde(path), status=status,
                            severity=severity, found=found, why=why, how=how, path=str(path), open=str(path.parent),
                            terminal=terminal)

    def git_state(self, file: Path) -> str | None:
        """tracked | ignored | untracked, or None when the file isn't in a git repository."""
        if not self.runner.which("git"):
            return None
        folder, name = str(file.parent), file.name
        inside = self.runner.run(["git", "-C", folder, "rev-parse", "--is-inside-work-tree"], timeout=15)
        if not inside.ok or inside.out.strip() != "true":
            return None
        if self.runner.run(["git", "-C", folder, "ls-files", "--error-unmatch", "--", name], timeout=15).ok:
            return "tracked"
        if self.runner.run(["git", "-C", folder, "check-ignore", "-q", "--", name], timeout=15).ok:
            return "ignored"
        return "untracked"

    def env_files(self, files: list[Path]) -> list[SettingCheck]:
        out = []
        for f in files:
            text = self.read(f)
            if text is None:
                continue
            secrets = find_secrets(text)
            state = self.git_state(f)
            if state == "tracked":
                what = f" It holds {describe(secrets)}." if secrets else ""
                out.append(self.check("env", f, "fail", Severity.high,
                                      f"This .env file is committed to git, so everyone with a copy of the repository "
                                      f"has what's in it.{what}",
                                      "Anything committed stays in the repository's history, including on GitHub and in "
                                      "every clone.",
                                      f"Change every key and password in it.{where_to_change(secrets)} Then stop "
                                      f"tracking it: git rm --cached {f.name}, add {f.name} to .gitignore, and commit. "
                                      "Removing it from old commits needs a history rewrite (git filter-repo)."))
            elif state == "untracked" and secrets:
                out.append(self.check("env", f, "warn", Severity.medium,
                                      f"Holds {describe(secrets)} and isn't in .gitignore, so it could be committed "
                                      "by accident.",
                                      "One git add . is enough to publish it.",
                                      f"Add {f.name} to the project's .gitignore."))
        return out

    def config_files(self) -> list[SettingCheck]:
        h, out = self.home, []
        why = "Any program you run, including a malicious package, can read files in your home folder and send them away."

        aws = self.read(h / ".aws" / "credentials")
        if aws:
            keys = [m.group(1) for m in re.finditer(r"aws_access_key_id\s*=\s*(AKIA[0-9A-Z]{16})", aws)]
            if keys:
                out.append(self.check("aws", h / ".aws" / "credentials", "warn", Severity.medium,
                                      f"{len(keys)} long-lived AWS access key{'s' if len(keys) != 1 else ''} stored in "
                                      f"plain text (ending …{', …'.join(k[-4:] for k in keys[:3])}).", why,
                                      "Sign in with AWS IAM Identity Center (aws configure sso) or keep keys in a "
                                      "credential helper such as aws-vault, then delete these keys in the AWS console."))
        for name, rx, label, how in [
            (".npmrc", r"_authToken\s*=\s*(?!\$\{)(\S+)", "An npm token",
             "Use an environment variable instead: _authToken=${NPM_TOKEN}, and change the token at npmjs.com."),
            (".pypirc", r"^\s*password\s*=\s*(?!\$\{|%\()(\S+)", "A PyPI password or token",
             "Use keyring (pip install keyring) or trusted publishing, and change the token at pypi.org."),
            (".git-credentials", r"://[^:\s]+:([^@\s]+)@", "Git passwords or tokens",
             "Use your system's credential store: git config --global credential.helper "
             "osxkeychain (macOS), manager (Windows) or libsecret (Linux). Then delete this file and change the tokens."),
            (".netrc", r"\bpassword\s+(\S+)", "Passwords", "Move them to your system's password store and delete the file."),
        ]:
            text = self.read(h / name)
            if text and re.search(rx, text, re.M):
                out.append(self.check("config", h / name, "warn", Severity.medium,
                                      f"{label} stored in plain text.", why, how))
        docker = self.read(h / ".docker" / "config.json")
        if docker:
            try:
                cfg = json.loads(docker)
                saved = [r for r, v in (cfg.get("auths") or {}).items() if isinstance(v, dict) and v.get("auth")]
            except ValueError:
                saved = []
            if saved:
                out.append(self.check("docker", h / ".docker" / "config.json", "warn", Severity.medium,
                                      f"Registry passwords stored in plain text for {', '.join(saved[:3])}.", why,
                                      "Set a credential store in this file (\"credsStore\": \"osxkeychain\", \"desktop\" "
                                      "or \"secretservice\"), then docker logout and docker login again."))
        gh = self.read(h / ".config" / "gh" / "hosts.yml")
        if gh and re.search(r"oauth_token:\s*\S+", gh):
            out.append(self.check("config", h / ".config" / "gh" / "hosts.yml", "warn", Severity.medium,
                                  "GitHub CLI's token is stored in plain text.", why,
                                  "Run gh auth logout, then gh auth login, which keeps the token in your system's "
                                  "credential store.", "gh auth logout && gh auth login"))
        return out

    def history(self) -> list[SettingCheck]:
        out = []
        for rel in HISTORY_FILES:
            path = self.home / rel
            text = self.read(path)
            secrets = [s for s in find_secrets(text or "") if s[0] != "Private key"]
            if secrets:
                out.append(self.check("history", path, "fail", Severity.high,
                                      f"Your command history holds {describe(secrets)}.",
                                      "Command history is a plain file that malware looks for first. A token typed "
                                      "on the command line stays there.",
                                      f"Change these tokens.{where_to_change(secrets)} Then delete the lines from "
                                      f"{self.tilde(path)} in a text editor. Next time, read secrets from a file or a "
                                      "prompt instead of typing them into commands."))
        return out

    def ssh_keys(self) -> list[SettingCheck]:
        out = []
        folder = self.home / ".ssh"
        try:
            files = [f for f in folder.iterdir() if f.is_file() and not f.name.endswith((".pub", ".old"))
                     and f.name not in ("known_hosts", "config", "authorized_keys") and f.stat().st_size < 64_000]
        except OSError:
            return out
        for f in sorted(files):
            text = self.read(f) or ""
            if "PRIVATE KEY" not in text[:200]:
                continue
            if ssh_key_encrypted(text) is False:
                keychain = " On a Mac, run ssh-add --apple-use-keychain afterwards so you don't have to type it."
                out.append(self.check("ssh", f, "warn", Severity.medium,
                                      "This SSH private key has no passphrase.",
                                      "Anyone or anything that copies the file can use it to reach your servers "
                                      "and git hosts.",
                                      "Add a passphrase. Your ssh-agent remembers it, so you don't type it each "
                                      "time." + keychain, terminal=f"ssh-keygen -p -f {_quote(str(f))}"))
        return out

    def run(self, env_files: list[Path]) -> list[SettingCheck]:
        results = self.env_files(env_files) + self.config_files() + self.history() + self.ssh_keys()
        order = {"fail": 0, "warn": 1}
        return sorted(results, key=lambda c: (order.get(c.status, 2), c.title))


def _quote(path: str) -> str:
    return "'" + path.replace("'", "'\"'\"'") + "'" if any(c in path for c in " '\"$`\\") else path

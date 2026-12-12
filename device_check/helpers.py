"""Small file operations that fixes run as commands, so they show in the preview, go
through approval and the activity log, and can be undone like any other change:

  python -m device_check.helpers trash PATH              move PATH to the Trash; prints where it went
  python -m device_check.helpers restore TRASHED ORIGINAL put it back
  python -m device_check.helpers autostart-off FILE      stop a Linux login item (XDG autostart)
  python -m device_check.helpers autostart-on FILE       start it again
"""
from __future__ import annotations

import os
import shutil
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from . import platforms


def trash_dir() -> Path:
    if platforms.current() == "mac":
        return Path.home() / ".Trash"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "Trash"


def trash(path: str) -> str:
    """Move to the Trash (macOS, Linux). Returns the new path. Windows uses the Recycle Bin
    through PowerShell instead, see sources/disk.py."""
    src = Path(path)
    if not src.exists() and not src.is_symlink():
        raise FileNotFoundError(f"{path} doesn't exist")
    base = trash_dir()
    files = base if platforms.current() == "mac" else base / "files"
    files.mkdir(parents=True, exist_ok=True)
    dest = files / src.name
    n = 1
    while dest.exists() or dest.is_symlink():
        n += 1
        dest = files / f"{src.name} {n}"
    if platforms.current() != "mac":
        # The freedesktop Trash records where each item came from, so file managers can restore it too.
        info = base / "info"
        info.mkdir(parents=True, exist_ok=True)
        (info / f"{dest.name}.trashinfo").write_text(
            f"[Trash Info]\nPath={quote(str(src.resolve()))}\nDeletionDate={datetime.now():%Y-%m-%dT%H:%M:%S}\n")
    shutil.move(str(src), str(dest))
    return str(dest)


def restore(trashed: str, original: str) -> None:
    src, dest = Path(trashed), Path(original)
    if dest.exists():
        raise FileExistsError(f"{original} exists again, so nothing was moved back")
    if not src.exists():
        raise FileNotFoundError(f"{trashed} isn't in the Trash any more (was it emptied?)")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src), str(dest))
    (src.parent.parent / "info" / f"{src.name}.trashinfo").unlink(missing_ok=True)


def user_autostart() -> Path:
    return Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "autostart"


def _set_hidden(text: str, hidden: bool) -> str:
    """Set or remove Hidden= in the [Desktop Entry] section of a .desktop file."""
    lines, out, in_entry, done = text.splitlines(), [], False, False
    for line in lines:
        s = line.strip()
        if s.startswith("["):
            if in_entry and hidden and not done:
                out.append("Hidden=true")
                done = True
            in_entry = s == "[Desktop Entry]"
        elif in_entry and s.split("=", 1)[0].strip() == "Hidden":
            if hidden and not done:
                out.append("Hidden=true")
                done = True
            continue
        out.append(line)
    if in_entry and hidden and not done:
        out.append("Hidden=true")
    return "\n".join(out) + "\n"


def autostart_off(file: str) -> str:
    """The standard way to stop a login item: a copy in the person's own autostart folder
    with Hidden=true (system entries stay untouched). Returns the file written."""
    src = Path(file)
    mine = user_autostart() / src.name
    text = (mine if mine.exists() else src).read_text(encoding="utf-8", errors="replace")
    mine.parent.mkdir(parents=True, exist_ok=True)
    if src.parent != mine.parent and not mine.exists():
        (mine.parent / f".{src.name}.device-check-copy").write_text("")   # remember we made the copy
    mine.write_text(_set_hidden(text, True), encoding="utf-8")
    return str(mine)


def autostart_on(file: str) -> str:
    src = Path(file)
    mine = user_autostart() / src.name
    marker = mine.parent / f".{src.name}.device-check-copy"
    if marker.exists():                      # our copy of a system entry: remove it
        mine.unlink(missing_ok=True)
        marker.unlink()
        return str(src)
    mine.write_text(_set_hidden(mine.read_text(encoding="utf-8", errors="replace"), False), encoding="utf-8")
    return str(mine)


def main(argv: list[str]) -> int:
    try:
        if argv[:1] == ["trash"] and len(argv) == 2:
            print(trash(argv[1]))
        elif argv[:1] == ["restore"] and len(argv) == 3:
            restore(argv[1], argv[2])
        elif argv[:1] == ["autostart-off"] and len(argv) == 2:
            print(autostart_off(argv[1]))
        elif argv[:1] == ["autostart-on"] and len(argv) == 2:
            print(autostart_on(argv[1]))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except OSError as e:
        print(str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

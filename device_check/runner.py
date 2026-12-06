"""Runs commands on this machine. Always an argument list, never a shell string,
so package names can't inject extra commands. Tests swap in a fake runner."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass


@dataclass
class Result:
    code: int
    out: str
    err: str = ""

    @property
    def ok(self) -> bool:
        return self.code == 0


class Runner:
    def which(self, name: str) -> str | None:
        return shutil.which(name)

    def run(self, argv: list[str], timeout: int = 120, env: dict[str, str] | None = None) -> Result:
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                               stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})})
            return Result(p.returncode, p.stdout, p.stderr)
        except FileNotFoundError:
            return Result(127, "", f"{argv[0]} not found")
        except subprocess.TimeoutExpired:
            return Result(124, "", f"timed out after {timeout}s")

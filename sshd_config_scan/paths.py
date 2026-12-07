"""Safe file access: every path resolves inside --root, and the host is never read."""
import glob
import os
from typing import Callable, List

MAX_FILE_BYTES = 1048576


class ScanError(Exception):
    """Unusable input; the message is printed after 'error: ' and the exit code is 2."""


def read_file(path: str) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(MAX_FILE_BYTES + 1)


def inside(root: str, path: str) -> bool:
    real = os.path.realpath(path)
    return real == root or real.startswith(root + os.sep)


def read_text(root: str, path: str, read_bytes: Callable[[str], bytes]) -> str:
    """Read one file inside root as strict UTF-8, at most 1,048,576 bytes."""
    if not inside(root, path):
        raise ScanError("path is outside --root")
    try:
        raw = read_bytes(path)
    except OSError:
        raise ScanError("cannot read input")
    if len(raw) > MAX_FILE_BYTES:
        raise ScanError("input is too large")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ScanError("input is not UTF-8")


def expand_include(root: str, pattern: str) -> List[str]:
    """Files matched by one Include pattern, in lexical order; relative patterns start at <root>/etc/ssh."""
    top = glob.escape(root)
    base = os.path.join(top, pattern.lstrip("/")) if pattern.startswith("/") else os.path.join(top, "etc", "ssh", pattern)
    found = sorted(glob.glob(base))
    return [path for path in found if os.path.isfile(path)]


def show(root: str, path: str) -> str:
    """The path as printed: relative to root with forward slashes."""
    return os.path.relpath(os.path.realpath(path), root).replace(os.sep, "/")

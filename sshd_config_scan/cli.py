"""Command line: python3 -B -m sshd_config_scan --root DIR [--config FILE] [--keys FILE ...] [--today DATE]."""
import datetime
import os
import re
from typing import Callable, List, NamedTuple, Optional, TextIO, Tuple

from sshd_config_scan.config import (
    Finding, effective, match_findings, password_findings, read_config, shadow_findings, table_lines, value_of,
)
from sshd_config_scan.keys import check_keys
from sshd_config_scan.paths import ScanError, read_file, read_text, show

USAGE = "expected --root DIR [--config FILE] [--keys FILE ...] [--today YYYY-MM-DD]"
CHECKS = ("effective-value", "match-loosen", "password-no-pam", "authorized-keys")


class Args(NamedTuple):
    root: str
    config: str
    keys: List[str]
    today: datetime.date


def parse_args(argv: List[str], clock: Callable[[], datetime.date]) -> Args:
    root: Optional[str] = None
    config = "etc/ssh/sshd_config"
    keys: List[str] = []
    today: Optional[datetime.date] = None
    index = 0
    while index < len(argv):
        flag = argv[index]
        if flag not in ("--root", "--config", "--keys", "--today") or index + 1 >= len(argv):
            raise ScanError(USAGE)
        value = argv[index + 1]
        index += 2
        if flag == "--root":
            root = value
        elif flag == "--config":
            config = value
        elif flag == "--keys":
            keys.append(value)
        else:
            if not re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$", value):
                raise ScanError("--today must be YYYY-MM-DD")
            try:
                today = datetime.date(int(value[:4]), int(value[5:7]), int(value[8:10]))
            except ValueError:
                raise ScanError("--today must be YYYY-MM-DD")
    if root is None:
        raise ScanError(USAGE)
    return Args(root, config, keys, today if today is not None else clock())


def scan(args: Args, read_bytes: Callable[[str], bytes]) -> Tuple[str, bool]:
    """Return (report text, whether any finding is an error); raises ScanError for unusable input."""
    if not os.path.isdir(args.root):
        raise ScanError("--root is not a directory")
    root = os.path.realpath(args.root)
    config = read_config(root, args.config, read_bytes)
    table = effective(config.settings)
    findings: List[Finding] = list(config.findings)
    findings += shadow_findings(config.settings, table)
    findings += match_findings(config.settings)
    findings += password_findings(table, show(root, os.path.join(root, args.config)))
    user_env = value_of(table, "permituserenvironment") == "yes"
    for path in args.keys:
        full = os.path.join(root, path)
        findings += check_keys(show(root, full), read_text(root, full, read_bytes), args.today, user_env)
    order = {name: number for number, name in enumerate(CHECKS)}
    findings.sort(key=lambda f: order[f.check])
    lines = ["%s %s:%d: %s: %s" % (f.check, f.file, f.line, f.severity, f.message) for f in findings]
    lines += table_lines(table)
    counts = " ".join("%s=%d" % (name, sum(1 for f in findings if f.check == name)) for name in CHECKS)
    lines.append("summary " + counts)
    return "\n".join(lines) + "\n", any(f.severity == "error" for f in findings)


def main(argv: List[str], out: TextIO, err: TextIO, read_bytes: Callable[[str], bytes] = read_file,
         clock: Callable[[], datetime.date] = datetime.date.today) -> int:
    try:
        report, failed = scan(parse_args(argv, clock), read_bytes)
    except ScanError as problem:
        err.write("error: %s\n" % problem)
        return 2
    out.write(report)
    return 1 if failed else 0

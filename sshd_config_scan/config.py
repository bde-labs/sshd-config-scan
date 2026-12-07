"""Read sshd_config and its Include files: first value wins, Match blocks listed, not evaluated."""
import os
import re
from typing import Callable, Dict, List, NamedTuple, Optional

from sshd_config_scan.paths import ScanError, expand_include, inside, read_text, show

MAX_DEPTH = 16
BOOLS = {"yes": "yes", "true": "yes", "no": "no", "false": "no"}
ROOT_LOGIN = {"yes": "yes", "no": "no", "prohibit-password": "prohibit-password",
              "without-password": "prohibit-password", "forced-commands-only": "forced-commands-only"}
# keyword (lower case) -> (display name, default, allowed values)
TRACKED = {
    "passwordauthentication": ("PasswordAuthentication", "yes", BOOLS),
    "kbdinteractiveauthentication": ("KbdInteractiveAuthentication", "yes", BOOLS),
    "permitrootlogin": ("PermitRootLogin", "prohibit-password", ROOT_LOGIN),
    "permitemptypasswords": ("PermitEmptyPasswords", "no", BOOLS),
    "permituserenvironment": ("PermitUserEnvironment", "no", BOOLS),
    "usepam": ("UsePAM", "no", BOOLS),
}
LOOSENING = ("passwordauthentication", "permitrootlogin", "permitemptypasswords", "kbdinteractiveauthentication")
LINE_RE = re.compile(r"^([A-Za-z0-9]+)(?:\s*=\s*|\s+)(.*)$")


class Setting(NamedTuple):
    key: str  # lower-case keyword
    value: str  # normalized value
    file: str
    line: int
    match: Optional[str]  # criteria of the enclosing Match block, verbatim, else None


class Finding(NamedTuple):
    check: str
    file: str
    line: int
    severity: str  # "error", "warning" or "note"
    message: str


class Scan(NamedTuple):
    settings: List[Setting]
    findings: List[Finding]


def split_args(rest: str) -> List[str]:
    """Split a value into arguments on white space, honouring double quotes."""
    args: List[str] = []
    for found in re.finditer(r'"([^"]*)"|(\S+)', rest):
        args.append(found.group(1) if found.group(1) is not None else found.group(2))
    return args


def parse_into(root: str, path: str, read_bytes: Callable[[str], bytes], match: Optional[str],
               stack: List[str], out: Scan) -> None:
    """Process one file; an Include is expanded at the point where it appears."""
    real = os.path.realpath(path)
    if real in stack or len(stack) >= MAX_DEPTH:
        raise ScanError("Include loop or nesting deeper than 16")
    text = read_text(root, path, read_bytes)
    name = show(root, path)
    current = match
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        found = LINE_RE.match(line)
        word, rest = (found.group(1), found.group(2).strip()) if found else (line, "")
        key = word.lower()
        if key == "match":
            current = rest
        elif key == "include":
            for pattern in split_args(rest):
                for target in expand_include(root, pattern):
                    if not inside(root, target):
                        raise ScanError("path is outside --root")
                    parse_into(root, target, read_bytes, current, stack + [real], out)
        elif key in TRACKED:
            display, _default, allowed = TRACKED[key]
            args = split_args(rest)
            if not args:
                out.findings.append(Finding("effective-value", name, number, "error", "%s has no value" % display))
            elif len(args) > 1:
                out.findings.append(Finding("effective-value", name, number, "error",
                                            "%s: garbage at end of line (sshd refuses to start)" % display))
            elif args[0].lower() not in allowed:
                out.findings.append(Finding("effective-value", name, number, "error",
                                            "%s does not accept \"%s\" (sshd refuses to start)" % (display, args[0])))
            else:
                out.settings.append(Setting(key, allowed[args[0].lower()], name, number, current))


def read_config(root: str, config: str, read_bytes: Callable[[str], bytes]) -> Scan:
    out = Scan([], [])
    parse_into(root, os.path.join(root, config), read_bytes, None, [], out)
    return out


def effective(settings: List[Setting]) -> Dict[str, Optional[Setting]]:
    """First global value per tracked keyword, or None when only the default applies."""
    result: Dict[str, Optional[Setting]] = {key: None for key in TRACKED}
    for setting in settings:
        if setting.match is None and result[setting.key] is None:
            result[setting.key] = setting
    return result


def value_of(table: Dict[str, Optional[Setting]], key: str) -> str:
    setting = table[key]
    return setting.value if setting is not None else TRACKED[key][1]


def shadow_findings(settings: List[Setting], table: Dict[str, Optional[Setting]]) -> List[Finding]:
    found: List[Finding] = []
    for setting in settings:
        winner = table[setting.key]
        if setting.match is None and winner is not None and winner is not setting:
            same = winner.value == setting.value
            found.append(Finding(
                "effective-value", setting.file, setting.line, "note" if same else "warning",
                "shadowed: %s %s is ignored; %s:%d already set %s (first value wins)"
                % (TRACKED[setting.key][0], setting.value, winner.file, winner.line, winner.value)))
    return found


def match_findings(settings: List[Setting]) -> List[Finding]:
    return [Finding("match-loosen", s.file, s.line, "warning",
                    "Match %s sets %s %s (criteria are shown, not evaluated)"
                    % (s.match, TRACKED[s.key][0], s.value))
            for s in settings if s.match is not None and s.key in LOOSENING and s.value == "yes"]


def password_findings(table: Dict[str, Optional[Setting]], config: str) -> List[Finding]:
    found: List[Finding] = []
    password, pam = table["passwordauthentication"], table["usepam"]
    where = password or pam
    file, line = (where.file, where.line) if where is not None else (config, 0)
    if value_of(table, "passwordauthentication") == "yes" and value_of(table, "usepam") != "yes":
        found.append(Finding(
            "password-no-pam", file, line, "warning",
            "PasswordAuthentication is yes and UsePAM is no or absent (UsePAM exists only in portable OpenSSH). "
            "OpenSSH 10.6p2 fixed a password-login bypass for key-only accounts on systems built without PAM "
            "(CVE-2026-123158, Alpine advisory of Nov 5, 2026). This scan cannot see the libc, the OpenSSH "
            "version or /etc/shadow, so it does not say whether this host is affected"))
    if value_of(table, "permitemptypasswords") == "yes" and value_of(table, "passwordauthentication") == "yes":
        empty = table["permitemptypasswords"]
        assert empty is not None
        found.append(Finding("password-no-pam", empty.file, empty.line, "error",
                             "PermitEmptyPasswords yes together with PasswordAuthentication yes lets accounts "
                             "with an empty password log in"))
    root_login = table["permitrootlogin"]
    if root_login is not None and root_login.value == "yes":
        found.append(Finding("password-no-pam", root_login.file, root_login.line, "warning",
                             "PermitRootLogin yes allows root to log in with a password when PasswordAuthentication is yes"))
    return found


def table_lines(table: Dict[str, Optional[Setting]]) -> List[str]:
    lines = []
    for key, (display, default, _allowed) in TRACKED.items():
        setting = table[key]
        where = "%s:%d" % (setting.file, setting.line) if setting is not None else "default"
        lines.append("effective %s=%s (%s)" % (display, setting.value if setting is not None else default, where))
    return lines

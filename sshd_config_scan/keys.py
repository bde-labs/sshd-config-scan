"""Read authorized_keys lines: split the option list and flag risky or ignored options (sshd(8))."""
import datetime
import difflib
import re
from typing import Dict, List, Optional, Tuple

from sshd_config_scan.config import Finding

FLAGS = ["agent-forwarding", "cert-authority", "no-agent-forwarding", "no-port-forwarding", "no-pty",
         "no-user-rc", "no-x11-forwarding", "port-forwarding", "pty", "no-touch-required", "verify-required",
         "restrict", "user-rc", "x11-forwarding"]
VALUED = ["command", "environment", "expiry-time", "from", "permitlisten", "permitopen", "principals", "tunnel"]
KEY_TYPES = ("ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-")
EXPIRY_RE = re.compile(r"^([0-9]{8})(?:([0-9]{4})([0-9]{2})?)?Z?$")
NO_FORWARDING = ("no-port-forwarding", "no-agent-forwarding", "no-x11-forwarding")


def split_line(line: str) -> Tuple[Optional[str], str]:
    """Return (option list text or None, the rest). The option list ends at the first space outside quotes."""
    text = line.lstrip()
    if text.startswith(KEY_TYPES):
        return None, text
    quoted = False
    escaped = False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\" and quoted:
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char in " \t" and not quoted:
            return text[:index], text[index:].lstrip()
    return text, ""


def split_options(text: str) -> Optional[List[str]]:
    """Split on commas outside double quotes; None when a quote is left open."""
    parts: List[str] = []
    current: List[str] = []
    quoted = False
    escaped = False
    for char in text:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\" and quoted:
            current.append(char)
            escaped = True
        elif char == '"':
            current.append(char)
            quoted = not quoted
        elif char == "," and not quoted:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return None if quoted else parts


def option_value(raw: str) -> Optional[str]:
    """The value of name="value" with backslash-quote unescaped; None when there is no quoted value."""
    if "=" not in raw:
        return None
    value = raw.split("=", 1)[1]
    if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        return None
    return value[1:-1].replace('\\"', '"')


def expiry_date(value: str) -> Optional[datetime.date]:
    found = EXPIRY_RE.match(value)
    if found is None:
        return None
    digits = found.group(1)
    try:
        day = datetime.date(int(digits[:4]), int(digits[4:6]), int(digits[6:8]))
        if found.group(2) is not None:
            if int(found.group(2)[:2]) > 23 or int(found.group(2)[2:]) > 59 or int(found.group(3) or 0) > 60:
                return None
        return day
    except ValueError:
        return None


def check_line(name: str, number: int, line: str, today: datetime.date, user_env: bool) -> List[Finding]:
    options, _rest = split_line(line)
    if options is None:
        return []
    found: List[Finding] = []

    def add(severity: str, message: str) -> None:
        found.append(Finding("authorized-keys", name, number, severity, message))

    parts = split_options(options)
    if parts is None:
        add("error", "an option list has an unclosed double quote")
        return found
    seen: Dict[str, List[str]] = {}
    for raw in parts:
        keyword = raw.split("=", 1)[0].lower()
        if keyword not in FLAGS and keyword not in VALUED:
            near = difflib.get_close_matches(keyword, FLAGS + VALUED, n=1, cutoff=0.8)
            hint = "; did you mean %s?" % near[0] if near else ""
            add("error", "unknown option \"%s\"%s" % (keyword, hint))
            continue
        value = option_value(raw)
        if keyword in VALUED and value is None:
            add("error", "option %s needs a double-quoted value" % keyword)
        elif keyword in FLAGS and "=" in raw:
            add("error", "option %s takes no value" % keyword)
        seen.setdefault(keyword, []).append(value if value is not None else "")
    if "command" in seen and "restrict" not in seen and not all(f in seen for f in NO_FORWARDING):
        add("warning", "command= without restrict (or all of no-port-forwarding, no-agent-forwarding and "
                       "no-X11-forwarding): sshd(8) notes the client may specify TCP and/or X11 forwarding unless "
                       "they are explicitly prohibited, e.g. using the restrict key option")
    if "principals" in seen and "cert-authority" not in seen:
        add("warning", "principals= is ignored on a key that is not marked cert-authority (sshd(8))")
    if "principals" in seen and "cert-authority" in seen:
        names = [n for n in seen["principals"][0].split(",") if n]
        if len(names) >= 2:
            add("note", "cert-authority with %d principals: OpenSSH before 10.3 matched a principals list of "
                        "more than one name incorrectly when a certificate principal contains a comma; "
                        "use OpenSSH 10.3 or later (release notes, Apr 2, 2026)" % len(names))
    for value in seen.get("expiry-time", []):
        day = expiry_date(value)
        if day is None:
            add("error", "expiry-time \"%s\" is not YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]" % value)
        elif day < today:
            add("warning", "expiry-time \"%s\" is before %s: the key is no longer accepted" % (value, today.isoformat()))
    if "environment" in seen and not user_env:
        add("note", "environment= is ignored while PermitUserEnvironment is no")
    return found


def check_keys(name: str, text: str, today: datetime.date, user_env: bool) -> List[Finding]:
    found: List[Finding] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if line and not line.startswith("#"):
            found.extend(check_line(name, number, line, today, user_env))
    return found

# sshd-config-scan

See which `sshd_config` values the server really uses: sshd keeps the first value it reads, so a fix at the bottom can silently do nothing.

[![Checks](https://github.com/bde-labs/sshd-config-scan/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/sshd-config-scan/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/sshd-config-scan sshd-config-scan --root ./ssh-copy

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/sshd-config-scan
sshd-config-scan --root ./ssh-copy

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/sshd-config-scan.git && cd sshd-config-scan
python3 -B -m sshd_config_scan --root samples/hardened
python3 -B -m sshd_config_scan --root samples/empty-passwords
bash check
```

Output of `python3 -B -m sshd_config_scan --root samples/empty-passwords` (exit code 1):

```text
password-no-pam etc/ssh/sshd_config:2: error: PermitEmptyPasswords yes together with PasswordAuthentication yes lets accounts with an empty password log in
effective PasswordAuthentication=yes (etc/ssh/sshd_config:1)
effective KbdInteractiveAuthentication=yes (default)
effective PermitRootLogin=prohibit-password (default)
effective PermitEmptyPasswords=yes (etc/ssh/sshd_config:2)
effective PermitUserEnvironment=no (default)
effective UsePAM=yes (etc/ssh/sshd_config:3)
summary effective-value=0 match-loosen=0 password-no-pam=1 authorized-keys=0
```

A static, offline reading aid for a made-up SSH server setup: one `sshd_config`, the files it pulls in with `Include`, and `authorized_keys` files. It shows what the server will actually use, because sshd keeps the **first** value it reads for a keyword, so a "fix" added at the bottom of a file can silently do nothing. It also lists `Match` blocks that loosen settings and flags risky or ignored `authorized_keys` options. It only reads files and never writes.

`sshd -T` on the real host is the authority. This tool does not know the OpenSSH version, the C library or the PAM stack, and it does not evaluate `Match` criteria.

## Usage

```
python3 -B -m sshd_config_scan --root DIR [--config etc/ssh/sshd_config] [--keys FILE ...] [--today YYYY-MM-DD]
```

Run it from this folder. Every path resolves inside `--root` (a path that leaves it is refused), so the host's `/etc/ssh`, `~/.ssh` and `/etc/shadow` are never read. `--config` and `--keys` are relative to `--root`. Relative `Include` paths start at `<root>/etc/ssh`; absolute ones are looked up under `--root`. `--today` defaults to the system date and only matters for `expiry-time`.

Exit 0: no finding of severity `error`. Exit 1: at least one `error`. Exit 2: unusable input (one `error:` line on stderr, nothing on stdout): bad arguments, unreadable or non-UTF-8 file, a file over 1,048,576 bytes, a path outside `--root`, or an `Include` loop or nesting deeper than 16.

## Output

One line per finding, `<check-id> <file>:<line>: <severity>: <message>`, files shown relative to `--root`; then one `effective <Keyword>=<value> (<file>:<line>)` line per tracked keyword (`(default)` when nothing sets it); then `summary` with a count per check id.

| Check | What it does |
|---|---|
| `effective-value` | First value wins, `Include` globs expand in lexical order where they appear, keywords are case-insensitive, `Key=value` and quoted values are accepted. Tracked keywords and defaults: PasswordAuthentication yes, KbdInteractiveAuthentication yes, PermitRootLogin prohibit-password, PermitEmptyPasswords no, PermitUserEnvironment no, UsePAM no (`UsePAM` exists only in portable OpenSSH). A later line for an already-set keyword is `shadowed` (a warning, or a note when the value is the same). A bad value or text after the value is an error, as sshd refuses to start. |
| `match-loosen` | Lists every `Match` block (criteria verbatim, not evaluated) that sets PasswordAuthentication, PermitRootLogin, PermitEmptyPasswords or KbdInteractiveAuthentication to `yes`. A block runs to the next `Match` or the end of its file, and an `Include` inside a block belongs to it. |
| `password-no-pam` | Warns when the effective PasswordAuthentication is yes and UsePAM is no or absent, citing OpenSSH 10.6p2 (CVE-2026-123158). It does not say the host is affected. PermitEmptyPasswords yes with PasswordAuthentication yes is an error. PermitRootLogin yes is a warning. |
| `authorized-keys` | Splits each line's options with quotes and backslash escapes. Unknown option (error, with a near-miss suggestion); a valued option without a quoted value, a flag with a value, or an unclosed quote (error); `command=` without `restrict` and without all of `no-port-forwarding`, `no-agent-forwarding`, `no-X11-forwarding` (warning); `principals=` without `cert-authority` (warning); `cert-authority` with two or more principals (note, fixed in OpenSSH 10.3); `expiry-time=` malformed (error) or before `--today` (warning, compared by date only); `environment=` while PermitUserEnvironment is no (note). |

## Limits

- Only the six keywords above are resolved. Keywords that can repeat, such as `HostKey`, `Port` or `AcceptEnv`, are not checked for shadowing.
- A `Match` line inside an included file ends with that file. This was not verified against the sshd source; use `sshd -T -C` on the host.
- Match criteria are never evaluated, and `ssh_config`, `known_hosts`, algorithm policy and certificates themselves are out of scope.
- Key blobs are opaque strings; no key is parsed. Key options are matched by name only.
- `expiry-time` ignores the time of day and the time zone.
- The length of password that triggers the 10.6p2 bug is not stated: the Alpine advisory says 257 to 1024 bytes and the GitHub advisory says 256 to 1024 characters.
- The CVE id for the 10.3 principals fix, CVE-2026-35414, comes from the Scout's research note and was not confirmed on NVD.
- No code was copied from lynis or ssh-audit. Man-page wording is quoted briefly from sshd(8), BSD-licensed.

## Sources (read Dec 1, 2026)

- OpenSSH release notes (10.6p2, 10.3): https://www.openssh.com/releasenotes.html
- Alpine advisory of Nov 5, 2026: https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass
- GHSA-4fcc-vm97-gx3x (CVE-2026-123158): https://github.com/advisories/GHSA-4fcc-vm97-gx3x
- sshd_config(5): https://man.openbsd.org/sshd_config.5 and sshd(8), AUTHORIZED_KEYS FILE FORMAT: https://man.openbsd.org/sshd.8

## Contributing

Bug reports, new made-up samples and rule fixes are welcome. Open an issue at https://github.com/bde-labs/sshd-config-scan/issues or start a thread at https://github.com/bde-labs/sshd-config-scan/discussions. Run `bash check` before you send a pull request.

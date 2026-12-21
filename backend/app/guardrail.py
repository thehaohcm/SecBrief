"""Blocklist for AI-proposed commands. Defense in depth only: the human still reads and runs every command."""
import re

# Allow-by-default + blocklist (as requested). Not a sandbox: a determined bypass is possible,
# which is why commands are never executed by this app.
_B = r"(?<![\w-])"  # token start
_E = r"(?![\w-])"  # token end

# Harmless redirects stripped before the ">" check.
_SAFE_REDIRECT = re.compile(r"(?:\d|&)?>\s*/dev/null|\d?>&\d")

_RULES: list[tuple[str, str]] = [
    (_B + r"rm" + _E, "rm"),
    (_B + r"mkfs(?:\.\w+)?" + _E, "mkfs"),
    (_B + r"dd" + _E, "dd"),
    (_B + r"(?:shred|truncate|mv|cp|tee|ln)" + _E, "file write/move"),
    (_B + r"(?:sudo|su|doas)" + _E, "privilege escalation (run read-only commands as the current user)"),
    (_B + r"(?:chmod|chown|chattr|chgrp)" + _E, "permission change"),
    (_B + r"(?:reboot|shutdown|halt|poweroff)" + _E, "power control"),
    (_B + r"(?:kill|pkill|killall)" + _E, "kill process"),
    (_B + r"(?:useradd|userdel|usermod|groupadd|groupdel|passwd)" + _E, "account change"),
    (_B + r"sed\s+(?:-\w*i|--in-place)", "in-place edit"),
    (_B + r"systemctl\s+(?:start|stop|restart|reload|enable|disable|mask|unmask|kill|daemon-reload|isolate)" + _E, "service control"),
    (_B + r"service\s+\S+\s+(?:start|stop|restart|reload)" + _E, "service control"),
    (
        _B + r"(?:apt|apt-get|yum|dnf|zypper|apk|pip3?|npm|gem)\s+(?:-\S+\s+)*"
        r"(?:install|remove|purge|upgrade|update|erase|autoremove|uninstall|add|del)" + _E,
        "package change",
    ),
    (_B + r"iptables\s+-[AIDFRXPZN]", "firewall change"),
    (_B + r"(?:curl|wget)\b.*\s(?:-o|-O|-T|-d|-X|--output|--data\S*|--upload-file|--post-\S+)(?=\s|=|$)", "download/upload/write via curl|wget"),
    (_B + r"(?:eval|exec|source|xargs)" + _E, "indirect execution"),
    (_B + r"(?:ba|z|da|k|c)?sh\s+-c", "shell -c"),
    (_B + r"(?:ssh|scp|sftp|rsync|nc|ncat|netcat|socat|telnet|ftp)" + _E, "remote/network tool"),
    (r"\|\s*(?:sudo\s+)?(?:ba|z|da|k|c)?sh" + _E, "pipe to shell"),
    (r"\|\s*(?:python[\d.]*|perl|ruby|node|php)" + _E, "pipe to interpreter"),
    (r"chmod\s+777", "chmod 777"),
    # Windows / PowerShell
    (
        _B + r"(?:Remove|Set|Stop|Restart|Start|Clear|Install|Uninstall|Disable|Enable|Move|Copy|Rename)-[A-Za-z]+"
        r"|New-Item|Out-File|Add-Content|Invoke-Expression|Invoke-Command|(?<![\w-])iex" + _E,
        "PowerShell state change",
    ),
    (_B + r"(?:del|erase|rmdir|rd|format|diskpart|taskkill)" + _E, "Windows destructive command"),
    (_B + r"(?:reg\s+(?:add|delete)|net\s+user|sc\s+(?:stop|delete|config))" + _E, "Windows config change"),
]
_COMPILED = [(re.compile(p, re.I), why) for p, why in _RULES]

_SYNTAX = [
    (re.compile(r"[\r\n]"), "multi-line command"),
    (re.compile(r";"), "command chaining ';'"),
    (re.compile(r"&"), "'&' (chaining/background)"),
    (re.compile(r"`|\$\(|[<>]\("), "command/process substitution"),
    (re.compile(r">"), "output redirection '>'"),
]

MAX_LEN = 1000


def check(command: str) -> str | None:
    """Return the reason the command is blocked, or None if it passes."""
    cmd = (command or "").strip()
    if not cmd:
        return "empty command"
    if len(cmd) > MAX_LEN:
        return "command too long"
    stripped = _SAFE_REDIRECT.sub(" ", cmd)
    for rx, why in _SYNTAX:
        if rx.search(stripped):
            return why
    for rx, why in _COMPILED:
        if rx.search(stripped):
            return why
    return None

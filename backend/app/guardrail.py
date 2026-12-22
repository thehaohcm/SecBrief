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
    (_B + r"(?:useradd|userdel|usermod|groupadd|groupdel)" + _E, "account change"),
    (r"(?:^|\|)\s*(?:\S*/)?passwd" + _E, "account change"),  # the command, not the /etc/passwd file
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
    # v3 hardening: commands may now be executed by the app (after an explicit Run click).
    (_B + r"(?:touch|mkdir|mkfifo|mknod)" + _E, "file/dir creation"),
    (_B + r"tar\s+(?:--\S+\s+)*-?[A-Za-z]*[xc]", "tar extract/create"),
    (_B + r"find" + _E + r".*\s-(?:delete|exec|execdir|ok|okdir|fprint0?|fprintf|fls)" + _E, "find with -delete/-exec/-fprint"),
    (_B + r"(?:g|m|n)?awk" + _E + r".*(?:system\s*\(|getline|popen|\|&|\|\s*[\"'])", "awk system()/pipe"),
    (_B + r"sed\b.*s(.)(?:(?!\1).)*\1(?:(?!\1).)*\1[gpIM\d]*[we]\b", "sed s///e or s///w"),
    (_B + r"(?:python[\d.]*|perl|ruby|node|php|lua)\s+(?:-\S+\s+)*-(?:c|e|E|r|-eval)" + _E, "interpreter inline code"),
    (
        _B + r"(?:docker|podman|nerdctl)" + _E + r"\s+(?:-\S+\s+)*(?:(?:container|image|volume|network|system|compose|node|service|stack|swarm|secret|context|plugin)\s+)?"
        r"(?:run|start|stop|restart|kill|rm|rmi|cp|create|commit|build|pull|push|prune|exec|update|rename|pause|unpause|load|save|import|export|tag|login|logout|attach|up|down|deploy|scale|rollback|join|leave|init|disconnect|connect|set|use|enable|disable|install|remove|upgrade)" + _E,
        "container state change (docker/podman)",
    ),
    (_B + r"(?:docker|podman|nerdctl)" + _E + r"\s+(?:-H|--host|--context|--config|--tls\S*)", "docker remote/alt daemon option"),
    (
        _B + r"(?:kubectl|oc|helm)" + _E + r"(?:\s+\S+)*?\s+(?:apply|delete|create|edit|patch|replace|scale|rollout|drain|cordon|uncordon|taint|label|annotate"
        r"|exec|cp|run|expose|set|port-forward|proxy|attach|debug|install|upgrade|uninstall|rollback|config|plugin)" + _E,
        "cluster state change (kubectl/helm)",
    ),
    (_B + r"(?:kubectl|oc)" + _E + r".*\bsecrets?\b", "reading cluster secrets"),
    (r"(?<![\w./-])(?:printenv|env)(?![\w.=/-])", "environment dump (may contain secrets)"),
    (
        r"/etc/(?:shadow|gshadow|sudoers|ssl/private)|\.ssh(?:/|\b)|id_(?:rsa|dsa|ecdsa|ed25519)"
        r"|\.(?:pem|pfx|p12|key|jks|keystore|kdbx)(?![\w-])|(?<![\w-])\.env(?![\w-])|/proc/[^\s/]*/environ"
        r"|\.aws/|\.kube/|\.docker/config|\.git-credentials|\.netrc|\.pgpass|\.bash_history|\.npmrc|\.pypirc|kubeconfig",
        "sensitive file (keys/credentials/secrets; output goes to the AI provider)",
    ),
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
    (re.compile(r"\|\|"), "command chaining '||'"),
    # Obfuscation that would dodge the word rules above (r''m, \rm, ${IFS}, $'\x72m').
    (re.compile(r"\$\{|\$['\"]|\w(?:''|\"\")\w|(?<![\w:=/\\.'\"-])\\[A-Za-z]"), "shell obfuscation (quote splicing / ${} / backslash escapes)"),
]

MAX_LEN = 1000

# The one allowed use of `docker exec`: [-u user] <container> <inner command>. Inner goes through every rule.
_DOCKER_EXEC = re.compile(r"^docker\s+exec\s+((?:(?:-u|--user)[\s=][\w.:-]+\s+)*)([A-Za-z0-9][\w.-]*)\s+(\S.*)$", re.S)


def check(command: str) -> str | None:
    """Return the reason the command is blocked, or None if it passes."""
    cmd = (command or "").strip()
    if not cmd:
        return "empty command"
    if len(cmd) > MAX_LEN:
        return "command too long"
    m = _DOCKER_EXEC.match(cmd)
    if m:
        return check(m.group(3))
    stripped = _SAFE_REDIRECT.sub(" ", cmd)
    for rx, why in _SYNTAX:
        if rx.search(stripped):
            return why
    for rx, why in _COMPILED:
        if rx.search(stripped):
            return why
    return None

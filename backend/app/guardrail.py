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
    (_B + r"wget\b.*\s(?:-o|-O|-T|-d|-X|--output|--data\S*|--upload-file|--post-\S+)(?=\s|=|$)", "download/upload/write via wget"),
    # Plain `wget URL` saves a file into the cwd: only the stdout forms (-O- / -qO-) are read-only.
    (_B + r"wget" + _E + r"(?!.*\s-[A-Za-z]*O-(?=\s|$))", "wget writes a file (use `curl -s URL`, or wget -qO- URL)"),
    # In lab mode this rule is replaced by the strict loopback-only validator _lab_curl().
    (_B + r"curl\b.*\s(?:-o|-O|-T|-d|-X|--output|--data\S*|--upload-file|--post-\S+)(?=\s|=|$)", "download/upload/write via curl"),
    # Scanners/exploit frameworks are never run by this app (not even in lab mode): suggest them as text only.
    (_B + r"(?:nmap|masscan|zmap|nikto|sqlmap|hydra|medusa|nuclei|msfconsole|msfvenom|msfrpcd|metasploit|searchsploit|hashcat|ffuf|gobuster|wfuzz)" + _E,
     "scanner/exploit tool (copy it and run manually in a lab)"),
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


# ---- Lab Active mode: the ONLY relaxation is a tightly allowlisted loopback-only curl ----
_CURL_FLAG = re.compile(r"^-[sSiIvkG]+$|^--(?:silent|show-error|head|include|verbose|insecure|path-as-is|compressed|get)$")
_CURL_VAL_SHORT = {"-X", "-H", "-d", "-A", "-m"}
_CURL_VAL_LONG = {"--request", "--header", "--data", "--data-raw", "--data-ascii", "--data-urlencode", "--user-agent",
                  "--max-time", "--connect-timeout"}
_LOOPBACK_URL = re.compile(r"^(?:https?://)?(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?(?:[/?#]\S*)?$", re.I)


def _lab_curl(args: list[str]) -> str | None:
    """args[0] is `curl`. Strict option allowlist; every positional must be a loopback URL; no file refs; no -L."""
    urls, i = 0, 1
    while i < len(args):
        t = args[i]
        takes_value = t in _CURL_VAL_SHORT or t in _CURL_VAL_LONG
        for tok in (t, args[i + 1] if takes_value and i + 1 < len(args) else ""):
            if "@" in tok:  # -d @file, --data-urlencode x@file, http://user@host
                return "lab curl: '@' (file reference / userinfo) not allowed"
        if takes_value:
            i += 2
            continue
        if _CURL_FLAG.match(t) or re.match(r"^-[XHdAm]\S+$", t):  # flags, or attached value like -XPOST
            i += 1
            continue
        m = re.match(r"^(--[a-z-]+)=", t)
        if m and m.group(1) in _CURL_VAL_LONG:
            i += 1
            continue
        if t.startswith("-"):
            return f"lab curl: option {t.split('=')[0]} not allowed (allowed: -s -S -i -I -v -k -G -X -H -d -A -m, --data*, --max-time)"
        if not _LOOPBACK_URL.match(t):
            return "lab curl: URL must be http(s) on localhost / 127.0.0.1 / [::1]"
        urls += 1
        i += 1
    return None if urls else "lab curl: a loopback URL is required"

def _lab_check(stripped: str) -> str | None:
    import shlex

    try:
        lex = shlex.shlex(stripped, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return "unparseable quoting"
    segs, cur = [], []
    for t in tokens:
        if t and set(t) <= set("|&;()<>"):
            segs.append(cur)
            cur = []
        else:
            cur.append(t)
    segs.append(cur)
    for seg in segs:
        for idx, t in enumerate(seg):
            if t.rsplit("/", 1)[-1].lower() == "curl":
                why = _lab_curl(seg[idx:])
                if why:
                    return why
    return None


def check(command: str, lab: bool = False) -> str | None:
    """Return the reason the command is blocked, or None if it passes.

    lab=True (Active Lab Mode) keeps every rule except that plain `curl` may use -X/-d/--data* against loopback only.
    """
    cmd = (command or "").strip()
    if not cmd:
        return "empty command"
    if len(cmd) > MAX_LEN:
        return "command too long"
    m = _DOCKER_EXEC.match(cmd)
    if m:
        return check(m.group(3), lab)
    stripped = _SAFE_REDIRECT.sub(" ", cmd)
    for rx, why in _SYNTAX:
        if rx.search(stripped):
            return why
    for rx, why in _COMPILED:
        if lab and why == "download/upload/write via curl":
            continue  # handled by the strict validator below
        if rx.search(stripped):
            return why
    if lab:
        return _lab_check(stripped)
    return None

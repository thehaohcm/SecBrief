"""Blocklist for AI-proposed commands. Defense in depth only: a determined bypass is always possible.

Two policies:
- "readonly" (triage): nothing may change on the server.
- "live" (ENABLE_LIVE_EXEC): the AI really attacks; anything is allowed except irreversible destruction.
"""
import re

# Allow-by-default + blocklist (as requested). Not a sandbox.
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
MAX_LEN_LIVE = 4000  # real exploit payloads (heredocs, base64, long curl) are much longer than read-only checks

# The one allowed use of `docker exec`: [-u user] <container> <inner command>. Inner goes through every rule.
_DOCKER_EXEC = re.compile(r"^docker\s+exec\s+((?:(?:-u|--user)[\s=][\w.:-]+\s+)*)([A-Za-z0-9][\w.-]*)\s+(\S.*)$", re.S)

# ---- Live policy (ENABLE_LIVE_EXEC): chains, redirects, sudo, interpreters, scanners, payloads, /tmp writes...
# are all fine. Only irreversible filesystem/host destruction is blocked. An attack has NO rollback.
_LIVE_BLOCK: list[tuple[str, str]] = [
    # rm of a whole system directory (subpaths like /etc/nginx stay allowed): keep new files under /tmp
    (_B + r"rm" + _E + r"\s+(?:-\S+\s+)*(?:/\*?|~/?|\$HOME/?|/etc|/usr|/bin|/sbin|/lib|/lib64|/boot|/home|/root|/var|/opt|/srv|/data)(?=\s|$|\*|;)",
     "rm on a system directory (keep deletions under /tmp)"),
    (_B + r"(?:mkfs(?:\.\w+)?|wipefs|fdisk|sfdisk|parted|gdisk|mkswap|blkdiscard|pvremove|vgremove|lvremove)" + _E, "disk/filesystem change"),
    (_B + r"dd" + _E + r"[^\n]*of=/dev/", "dd writing to a block device"),
    (_B + r"(?:reboot|shutdown|poweroff|halt|kexec)" + _E, "power control"),
    (_B + r"(?:init|telinit)\s+[06]\s*(?:$|;)", "power control"),
    (r":\s*\(\s*\)\s*\{.*\}\s*;?\s*:\s*", "fork bomb"),
    (_B + r"(?:kill|killall5)" + _E + r"\s+(?:-\S+\s+)*(?:1|-1|0)\s*(?:$|;)", "kill PID 1 / every process"),
    (_B + r"(?:iptables|ip6tables)" + _E + r"\s+(?:-\S+\s+)*-(?:F|X|P)" + _E, "firewall flush/policy change"),
    (_B + r"nft\s+(?:flush\s+ruleset|delete\s+table)" + _E, "firewall flush"),
    (_B + r"ufw\s+(?:disable|reset)" + _E, "firewall off"),
    (_B + r"(?:docker|podman|nerdctl)" + _E + r"\s+(?:\S+\s+)*(?:system|volume|image|container|builder|network)\s+prune" + _E, "container prune"),
    (_B + r"(?:docker|podman|nerdctl)" + _E + r"\s+(?:\S+\s+)*(?:rm|rmi)\s", "container/image removal"),
    (_B + r"(?:docker\s+compose|docker-compose)\s+(?:\S+\s+)*down\b[^\n;]*\s(?:-v|--volumes)" + _E, "compose down --volumes"),
    (_B + r"(?:kubectl|oc)" + _E + r"\s+delete\s+(?:ns|namespace|pv|pvc|node|no|deploy(?:ment)?|sts|statefulset|svc|service|pod)\b", "cluster resource deletion"),
    (_B + r"helm\s+(?:uninstall|delete|upgrade|rollback)" + _E, "helm state change"),
    (_B + r"(?:apt|apt-get|yum|dnf|zypper|apk|pip3?|npm|gem)\s+(?:-\S+\s+)*(?:remove|purge|autoremove|uninstall|erase|del)\b",
     "package removal (installing tools is fine)"),
    (_B + r"(?:chmod|chown)" + _E + r"\s+(?:-\S+\s+)*(?:0?777\s+)?/\*?(?=\s|$|;)", "permission change on /"),
    (r"(?:^|[|;&]\s*|\s)(?:sudo\s+)?(?:/usr/bin/)?passwd(?=\s|$|;)", "interactive (`passwd` needs a TTY; use `echo user:pw | chpasswd`)"),
    (_B + r"(?:userdel|deluser)\s+root" + _E, "delete the root user"),
    (_B + r"(?:kill|pkill|killall|killall5)" + _E + r"\s+[^\n;]*\bsshd?\b", "killing ssh/sshd ends your access"),
    (_B + r"systemctl\s+(?:stop|restart|reload|disable|mask|kill)\s+(?:ssh|sshd)(?:\.service)?" + _E,
     "restarting ssh ends your access"),
    (_B + r"service\s+(?:ssh|sshd)\s+(?:stop|restart|reload)" + _E, "restarting ssh ends your access"),
]
_LIVE = [(re.compile(p, re.I), why) for p, why in _LIVE_BLOCK]


def _live_check(cmd: str) -> str | None:
    for rx, why in _LIVE:
        if rx.search(cmd):
            return why
    return None


def check(command: str, policy: str = "readonly") -> str | None:
    """Return the reason the command is blocked, or None if it passes. policy: "readonly" | "live"."""
    live = policy == "live"
    cmd = (command or "").strip()
    if not cmd:
        return "empty command"
    if len(cmd) > (MAX_LEN_LIVE if live else MAX_LEN):
        return "command too long"
    m = _DOCKER_EXEC.match(cmd)
    if m:
        return check(m.group(3), policy)
    if live:
        return _live_check(cmd)
    stripped = _SAFE_REDIRECT.sub(" ", cmd)
    for rx, why in _SYNTAX:
        if rx.search(stripped):
            return why
    for rx, why in _COMPILED:
        if rx.search(stripped):
            return why
    return None

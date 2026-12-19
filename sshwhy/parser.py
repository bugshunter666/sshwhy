"""Turn raw `ssh -vvv` output into facts.

OpenSSH's debug output is not a stable API, so every pattern is optional and
unmatched lines are ignored rather than treated as errors.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

R = {
    "config": re.compile(r"^debug\d: Reading configuration data (.+)$"),
    "applied": re.compile(r"^debug\d: (\S+) line (\d+): Applying options for (.+)$"),
    "target": re.compile(r"^debug\d: Connecting to (\S+) \[([^\]]+)\] port (\d+)"),
    "target_plain": re.compile(r"^debug\d: Connecting to (\S+) port (\d+)"),
    "established": re.compile(r"^debug\d: Connection established\."),
    "identity": re.compile(r"^debug\d: identity file (.+?) type (-?\d+)$"),
    "offer": re.compile(r"^debug\d: Offering public key: (.+)$"),
    "accept": re.compile(r"^debug\d: Server accepts key: (.+)$"),
    "methods": re.compile(r"^debug\d: Authentications that can continue: (.+)$"),
    "next": re.compile(r"^debug\d: Next authentication method: (\S+)$"),
    "no_more": re.compile(r"^debug\d: No more authentication methods to try\."),
    "denied": re.compile(r"^(?:[^\s@]+@)?(\S+): Permission denied \(([^)]*)\)"),
    "success": re.compile(r"^debug\d: Authentication succeeded \((\S+)\)"),
    "authenticated": re.compile(r"^Authenticated to .* using \"([^\"]+)\""),
    "bad_perms": re.compile(r"^debug\d: Load key \"([^\"]+)\": (bad permissions|Permission denied|No such file or directory)"),
    "unprotected": re.compile(r"Permissions (\d{3,4}) for '([^']+)' are too open"),
    "agent_refused": re.compile(r"agent refused operation"),
    "agent_error": re.compile(r"^debug\d: (error fetching identities|ssh_get_authentication_socket|get_agent_identities|No agent)"),
    "too_many": re.compile(r"Too many authentication failures"),
    "hostkey_changed": re.compile(r"REMOTE HOST IDENTIFICATION HAS CHANGED"),
    "hostkey_failed": re.compile(r"Host key verification failed"),
    "hostkey_strict": re.compile(r"has changed and you have requested strict checking|^No \S+ host key is known for .* and you have requested strict checking"),
    "no_mutual": re.compile(r"no mutual signature algorithm|not in PubkeyAcceptedKeyTypes|no matching (?:host )?key exchange method"),
    "client": re.compile(r"Local version string SSH-[\d.]+-(OpenSSH_[\w.\-]+)"),
    "server": re.compile(r"remote software version (OpenSSH_[\w.\-]+|dropbear[\w.\-]*)", re.I),
    "network": re.compile(r"Connection refused|Connection timed out|Network is unreachable|Could not resolve hostname|Connection reset by peer|Connection closed by|No route to host|Temporary failure in name resolution"),
    "skipped": re.compile(r"^debug\d: Skipping (?:ssh-\S+|ecdsa-\S+|sk-\S+) key (.+?): (.+)$"),
}


@dataclass
class Line:
    no: int
    text: str


@dataclass
class Session:
    lines: List[str] = field(default_factory=list)
    config_files: List[Tuple[int, str]] = field(default_factory=list)
    applied: List[Tuple[int, str, int, str]] = field(default_factory=list)
    target: Optional[Tuple[str, str, int]] = None
    established: bool = False
    identities: List[Tuple[int, str]] = field(default_factory=list)
    offered: List[Line] = field(default_factory=list)
    accepted: List[Line] = field(default_factory=list)
    methods: List[Tuple[int, List[str]]] = field(default_factory=list)
    denied: List[Tuple[int, str, List[str]]] = field(default_factory=list)
    success: Optional[Tuple[int, str]] = None
    authenticated: Optional[Tuple[int, str]] = None
    bad_perms: List[Tuple[int, str, str]] = field(default_factory=list)
    unprotected: List[Tuple[int, str, str]] = field(default_factory=list)
    agent_refused: List[Line] = field(default_factory=list)
    agent_error: List[Line] = field(default_factory=list)
    too_many: Optional[Line] = None
    hostkey_changed: Optional[Line] = None
    hostkey_failed: Optional[Line] = None
    hostkey_strict: Optional[Line] = None
    no_mutual: List[Line] = field(default_factory=list)
    network: List[Line] = field(default_factory=list)
    skipped: List[Tuple[int, str, str]] = field(default_factory=list)
    client_version: Optional[str] = None
    server_version: Optional[str] = None

    @property
    def failed(self) -> bool:
        return self.success is None

    @property
    def last_denied(self) -> Optional[List[str]]:
        return self.denied[-1][2] if self.denied else None

    @property
    def last_denied_line(self) -> Optional[int]:
        return self.denied[-1][0] if self.denied else None


def parse(text: str) -> Session:
    s = Session(lines=text.splitlines())
    for no, raw in enumerate(s.lines, start=1):
        line = raw.rstrip()
        m = R["config"].match(line)
        if m:
            s.config_files.append((no, m.group(1)))
            continue
        m = R["applied"].match(line)
        if m:
            s.applied.append((no, m.group(1), int(m.group(2)), m.group(3)))
            continue
        m = R["target"].match(line)
        if m:
            s.target = (m.group(1), m.group(2), int(m.group(3)))
            continue
        m = R["target_plain"].match(line)
        if m:
            s.target = (m.group(1), "", int(m.group(2)))
            continue
        if R["established"].match(line):
            s.established = True
            continue
        m = R["identity"].match(line)
        if m:
            s.identities.append((no, m.group(1)))
            continue
        m = R["offer"].match(line)
        if m:
            s.offered.append(Line(no, line))
            continue
        m = R["accept"].match(line)
        if m:
            s.accepted.append(Line(no, line))
            continue
        m = R["methods"].match(line)
        if m:
            s.methods.append((no, [x.strip() for x in m.group(1).split(",")]))
            continue
        m = R["denied"].match(line)
        if m:
            s.denied.append((no, m.group(1), [x.strip() for x in m.group(2).split(",")]))
            continue
        m = R["success"].match(line)
        if m:
            s.success = (no, m.group(1))
            continue
        m = R["authenticated"].match(line)
        if m:
            s.authenticated = (no, m.group(1))
            continue
        m = R["bad_perms"].match(line)
        if m:
            s.bad_perms.append((no, m.group(1), m.group(2)))
            continue
        m = R["unprotected"].match(line)
        if m:
            s.unprotected.append((no, m.group(1), m.group(2)))
            continue
        if R["agent_refused"].search(line):
            s.agent_refused.append(Line(no, line))
            continue
        m = R["agent_error"].match(line)
        if m:
            s.agent_error.append(Line(no, line))
            continue
        if R["too_many"].search(line):
            s.too_many = Line(no, line)
            continue
        if R["hostkey_changed"].search(line):
            s.hostkey_changed = Line(no, line)
            continue
        if R["hostkey_failed"].search(line):
            s.hostkey_failed = Line(no, line)
            continue
        if R["hostkey_strict"].search(line):
            s.hostkey_strict = Line(no, line)
            continue
        if R["no_mutual"].search(line):
            s.no_mutual.append(Line(no, line))
            continue
        m = R["client"].search(line)
        if m:
            s.client_version = m.group(1)
            continue
        m = R["server"].search(line)
        if m:
            s.server_version = m.group(1)
            continue
        if R["network"].search(line):
            s.network.append(Line(no, line))
            continue
        m = R["skipped"].match(line)
        if m:
            s.skipped.append((no, m.group(1), m.group(2)))
            continue
    return s

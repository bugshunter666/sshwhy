"""Turn parsed facts into one cause and one fix."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import List

from .parser import Line, Session


@dataclass
class Verdict:
    code: str
    cause: str
    fix: List[str] = field(default_factory=list)
    evidence: List[Line] = field(default_factory=list)
    confidence: str = "high"


def _key_name(entry: str) -> str:
    """Pull the key path out of an 'Offering public key: ...' debug line."""
    m = re.search(r"key: (.+)$", entry)
    body = (m.group(1) if m else entry).strip()
    return body.split()[0] if body else entry


def diagnose(s: Session) -> Verdict:
    offered = [_key_name(o.text) for o in s.offered]
    methods = s.methods[-1][1] if s.methods else (s.last_denied or [])
    n_offered = len(s.offered)
    denied_methods = s.last_denied or []

    # 1. The connection never got to authentication.
    if not s.established and s.network:
        first = s.network[0]
        return Verdict(
            "network",
            "The connection did not get as far as authentication. The network "
            "layer failed first, so no key was ever offered.",
            [
                "Check the host and port, then test reachability: nc -vz <host> 22",
                "If the host is behind a jump host, check ProxyJump in your ssh config.",
            ],
            [first],
        )

    # 2. Host key problems stop the handshake before auth.
    if s.hostkey_changed:
        host = s.target[0] if s.target else "the host"
        return Verdict(
            "hostkey-changed",
            f"The host key for {host} is different from the one in known_hosts. "
            "SSH refuses to continue, so this is not a key or password problem.",
            [
                f"Confirm the change is expected (the server was rebuilt or rekeyed), then run: ssh-keygen -R {host}",
                "If you did not expect it, stop: this is what a man-in-the-middle looks like.",
            ],
            [s.hostkey_changed] + ([s.hostkey_failed] if s.hostkey_failed else []),
        )
    if s.hostkey_strict or s.hostkey_failed:
        host = s.target[0] if s.target else "the host"
        line = s.hostkey_strict or s.hostkey_failed
        return Verdict(
            "hostkey-unknown",
            f"SSH has no saved host key for {host} and strict checking is on, "
            "so it stops before authentication.",
            [
                f"Fetch and inspect the key first: ssh-keyscan -t ed25519 {host}",
                "Then add it to known_hosts, or set StrictHostKeyChecking=accept-new for that host only.",
            ],
            [line],
        )

    # 3. The key files themselves.
    if s.bad_perms:
        no, path, why = s.bad_perms[0]
        if why == "bad permissions":
            fix = [
                f"chmod 600 {path}",
                "chmod 700 ~/.ssh",
                "chmod 600 ~/.ssh/config 2>/dev/null; chmod 644 ~/.ssh/*.pub",
            ]
            cause = f"SSH refused to use {path} because the file permissions are too open."
        elif why == "No such file or directory":
            fix = [
                "The config points at a key that does not exist. Check IdentityFile lines in ~/.ssh/config.",
                "sshwhy does not create keys; generate one with: ssh-keygen -t ed25519",
            ]
            cause = f"A key file referenced by your config is missing: {path}."
        else:
            fix = [f"Check that you can read {path} as this user, then retry."]
            cause = f"SSH could not read the key file {path} ({why})."
        return Verdict("key-permissions", cause, fix, [Line(no, s.lines[no - 1])])

    # 4. Nothing was offered at all.
    if (n_offered == 0 and s.denied and "publickey" in denied_methods
            and not (s.no_mutual or s.skipped)):
        detail = ""
        if s.agent_error:
            detail = " The agent also reported a problem, so the agent is the likely cause."
        return Verdict(
            "no-keys-offered",
            "No key was offered to the server, so the server had nothing to accept."
            + detail,
            [
                "Check the agent first: echo $SSH_AUTH_SOCK && ssh-add -l",
                "Then check the key exists with the default name: ls -l ~/.ssh/id_ed25519 ~/.ssh/id_rsa",
                "If the key has a custom name, it must be named in ~/.ssh/config with IdentityFile.",
            ],
            ([s.agent_error[0]] if s.agent_error else [])
            + [Line(s.last_denied_line, s.lines[s.last_denied_line - 1])] if s.last_denied_line else [],
        )

    # 5. Too many keys tried before the right one.
    if s.too_many or n_offered > 5:
        line = s.too_many or (s.offered[5] if len(s.offered) > 5 else s.offered[-1])
        return Verdict(
            "too-many-keys",
            f"The client offered {n_offered} keys and the server dropped the connection "
            "after too many attempts. The right key may never have been tried.",
            [
                "Pin one key for this host in ~/.ssh/config:\n"
                "  Host <name>\n"
                "    IdentitiesOnly yes\n"
                "    IdentityFile ~/.ssh/<key>"
            ],
            [line],
        )

    # 6. The agent had the key but would not sign.
    if s.agent_refused:
        return Verdict(
            "agent-refused",
            "The agent holds the key but refused to sign with it. This is a locked "
            "agent or a keychain approval prompt that was dismissed.",
            [
                "Unlock the agent: ssh-add -K ~/.ssh/<key> (macOS) or ssh-add ~/.ssh/<key>",
                "If a GUI prompt appeared, approve it and retry.",
            ],
            s.agent_refused[:2],
        )

    # 7. The server does not accept this key type.
    if s.no_mutual or (s.skipped and n_offered == 0):
        evidence = s.no_mutual[:1] or [Line(s.skipped[0][0], f"skipped key {s.skipped[0][1]}: {s.skipped[0][2]}")]
        return Verdict(
            "key-type-rejected",
            "The server does not accept the type of key you have, so the key was "
            "skipped before it was offered.",
            [
                "Ask the server what it accepts: ssh -vvv will list server-sig-algs; or run ssh -Q key.",
                "An older server may need an RSA key with: ssh-keygen -t rsa -b 4096",
                "Newer clients can be told to allow the old algorithm for one host in ~/.ssh/config.",
            ],
            evidence,
        )

    # 8. The server allows publickey but rejected every key.
    if n_offered > 0 and s.denied and "publickey" in denied_methods:
        keys = ", ".join(offered[:4]) + (" ..." if n_offered > 4 else "")
        evidence = list(s.offered[:3])
        if s.last_denied_line:
            evidence.append(Line(s.last_denied_line, s.lines[s.last_denied_line - 1]))
        return Verdict(
            "keys-rejected",
            f"You offered {n_offered} key(s) ({keys}) and the server rejected every one. "
            "The keys reached the server, so this is a server-side authorization "
            "problem, not a local one.",
            [
                "Confirm you are the user the key belongs to (the username in the error line).",
                "On the server: grep -F \"$(cut -d' ' -f2 ~/.ssh/<key>.pub)\" ~/.ssh/authorized_keys",
                "Check the server's sshd_config for AllowUsers, AuthorizedKeysFile and PubkeyAuthentication.",
            ],
            evidence,
        )

    # 9. Publickey is not offered by the server at all.
    if s.denied and "publickey" not in denied_methods and denied_methods:
        return Verdict(
            "publickey-disabled",
            "The server does not offer publickey authentication. Only these methods "
            "were allowed: " + ", ".join(denied_methods) + ".",
            [
                "Use the method the server allows, or ask the admin to enable PubkeyAuthentication.",
            ],
            [Line(s.last_denied_line, s.lines[s.last_denied_line - 1])] if s.last_denied_line else [],
        )

    # 10. Authenticated but still refused.
    if s.accepted and s.denied:
        return Verdict(
            "account-rejected",
            "The key was accepted but the session was still refused. The account "
            "itself is the problem: no shell, a forced command, or a login restriction.",
            [
                "Check the account's shell on the server: getent passwd <user>",
                "Check /etc/ssh/sshd_config for ForceCommand, AllowUsers or a Match block for this user.",
            ],
            s.accepted[:1],
        )

    if s.success:
        method = s.success[1]
        key = _key_name(s.accepted[-1].text) if s.accepted else ""
        cause = f"Login succeeded with {method}" + (f" using {key}." if key else ".")
        return Verdict("success", cause, [], s.accepted[:1])

    return Verdict(
        "unknown",
        "sshwhy could not find a known cause in this output. It may be truncated, "
        "or from an OpenSSH version whose wording is not recognised yet.",
        [
            "Re-run with -vvv and keep the whole output, not only the last lines.",
            "Open an issue with the output attached and the client version from the first line.",
        ],
        s.lines[:0],
        confidence="low",
    )

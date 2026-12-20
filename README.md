# sshwhy

[![test](https://github.com/bugshunter666/sshwhy/actions/workflows/test.yml/badge.svg)](https://github.com/bugshunter666/sshwhy/actions/workflows/test.yml)

Explain why an SSH login failed, in one cause and one fix.

```
pipx install git+https://github.com/bugshunter666/sshwhy
```

There is no PyPI package. The repository and its release are the only source; the name is
unclaimed on PyPI, not ours.

```
sshwhy 0.1.0
  deploy.example.com  client OpenSSH_9.6p1  server OpenSSH_8.9p1

CAUSE
  You offered 2 key(s) (/home/ahmed/.ssh/id_ed25519, /home/ahmed/.ssh/id_rsa) and the server rejected every one. The keys reached the server, so this is a server-side authorization problem, not a local one.

FIX
  1. Confirm you are the user the key belongs to (the username in the error line).
  2. On the server: grep -F "$(cut -d' ' -f2 ~/.ssh/<key>.pub)" ~/.ssh/authorized_keys
  3. Check the server's sshd_config for AllowUsers, AuthorizedKeysFile and PubkeyAuthentication.

FROM YOUR OUTPUT
     10  debug1: Offering public key: /home/ahmed/.ssh/id_ed25519 ED25519 SHA256:AAAA1111 explicit
     12  debug1: Offering public key: /home/ahmed/.ssh/id_rsa RSA SHA256:BBBB2222 explicit
     16  deploy@deploy.example.com: Permission denied (publickey).

CONFIG THAT APPLIED
  /home/ahmed/.ssh/config line 4: *
```

_Captured with `sshwhy --log tests/fixtures/keys_rejected.log`, one of the recorded OpenSSH fixtures in this repo._


## Why this exists

`Permission denied (publickey)` is one message with at least six different causes:

| What you see | What it usually means |
|---|---|
| no key offered at all | agent not running, key not in the default location, or no `IdentityFile` |
| `Load key ...: bad permissions` | key file is readable by others |
| many keys offered, then a disconnect | `MaxAuthTries` reached before the right key was tried |
| agent holds the key but will not sign | locked agent or a dismissed keychain prompt |
| key skipped as an unsupported type | server and client share no signature algorithm |
| keys offered and all rejected | key is not in the server's `authorized_keys` for that user |
| key accepted, session still refused | account has no shell, a forced command, or a login restriction |

Plus two that are not authentication at all: a changed host key, and a connection that
never opened. `ssh -vvv` contains the answer in every case, spread over 40 to 400 lines.
`sshwhy` reads that output and prints the one cause, the fix, and the lines from your own
log that prove it.

## Install

```
pipx install git+https://github.com/bugshunter666/sshwhy
```

or, without pipx:

```
python3 -m pip install --user git+https://github.com/bugshunter666/sshwhy
```

Written for Python 3.8 or newer (run here on 3.10), and needs the `ssh` client on your PATH.

## Use it

Diagnose a live connection (it runs `ssh -vvv -o BatchMode=yes` for you):

```
sshwhy deploy@example.com
sshwhy deploy@example.com -p 2222 -i ~/.ssh/deploy_key
```

Diagnose output you already have, on a machine with no network:

```
ssh -vvv deploy@example.com 2>&1 | sshwhy --log -
sshwhy --log /tmp/ssh-debug.txt
```

Machine readable, for scripts and CI:

```
sshwhy --log /tmp/ssh-debug.txt --json
```

Exit codes: `0` login succeeded, `1` a cause was found, `2` cause not recognised,
`3` bad usage or no output to read.

A usage error (an unknown flag, a missing required option) exits 3 as well: the parser's default of 2 is overridden so that 2 keeps its single meaning here.

`--json` returns `code`, `confidence`, `cause`, `fix`, `evidence` (line number and text),
`config` (the config files and patterns that applied), `client`, `server` and `success`.

## Supported OpenSSH output

The parser is built against OpenSSH client debug output. The fixtures in `tests/fixtures/`
cover the wording used by 8.9p1 and 9.6p1, which is what current Debian and Ubuntu ship, and
those are the only two versions it has been checked against. Other releases may word the same
events differently; when a log is not recognised `sshwhy` says so and exits `2` instead of
guessing.

Not supported: PuTTY, Dropbear's client, and Tectia. If a log comes from a version whose
wording is not recognised, `sshwhy` says so and exits `2` rather than guessing.

## Limits, honestly

- It explains, it does not fix. Nothing is changed on your machine or the server.
- It reads `ssh -vvv` text, which OpenSSH does not promise to keep stable. New wording
  falls through to "not recognised" instead of a wrong answer, but that means a version
  bump can need a parser update.
- It does not diagnose password or 2FA failures beyond naming the method the server
  allows. Keyboard-interactive prompts are interactive by nature.
- It needs the whole log, not the last few lines. The useful evidence is usually in the
  middle.
- It never reads, copies or transmits your private keys. It only reads paths and messages
  that ssh already printed.
- The suggested fix commands are suggestions. Read them before running them.

## Development

```
git clone https://github.com/bugshunter666/sshwhy
cd sshwhy
python3 -m unittest discover -s tests
```

No dependencies outside the standard library. Tests run offline against the recorded
fixtures.

## License

MIT

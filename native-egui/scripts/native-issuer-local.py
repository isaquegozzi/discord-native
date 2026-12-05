#!/usr/bin/env python3
"""Safe, opt-in localhost issuer launcher for the normal Discord Native app.

No Discord account/session is read. No browser or desktop is opened by setup.
The OAuth application operator enters credentials in a private local file.
"""

import argparse
import os
from pathlib import Path
import re
import socket
import stat
import sys

PORT = 39675
ROOT = Path(__file__).resolve().parents[5]
APP = Path(__file__).resolve().parents[2]
TARGET = ROOT / "cache/r4/targets/integration/release"
NAMES = {"SERVICE_OAUTH_CLIENT_ID", "SERVICE_OAUTH_CLIENT_SECRET"}


def private_regular(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
        raise ValueError(f"{path.name} must be a regular file with mode 0600 or stricter")
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise ValueError(f"{path.name} must be owned by current user")


def private_directory(path: Path) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise ValueError("issuer state directory must be a real directory with mode 0700 or stricter")
    if hasattr(os, "getuid") and info.st_uid != os.getuid():
        raise ValueError("issuer state directory must be owned by current user")


def read_hex(path: Path) -> str:
    private_regular(path)
    value = path.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", value) or value == "0" * 64:
        raise ValueError(f"invalid {path.name}; expected a nonzero 64-digit hex value")
    return value


def read_oauth(path: Path) -> dict[str, str]:
    private_regular(path)
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError("invalid OAuth file format (expected NAME=value)")
        name, value = line.split("=", 1)
        if name not in NAMES or name in values:
            raise ValueError("OAuth file contains unexpected or duplicate key")
        if not value or value != value.strip() or "\x00" in value:
            raise ValueError(f"invalid or missing {name} in local OAuth file")
        values[name] = value
    if set(values) != NAMES:
        raise ValueError("OAuth file needs SERVICE_OAUTH_CLIENT_ID and SERVICE_OAUTH_CLIENT_SECRET")
    client_id = values["SERVICE_OAUTH_CLIENT_ID"]
    if not re.fullmatch(r"[0-9]{1,24}", client_id) or int(client_id) == 0:
        raise ValueError("SERVICE_OAUTH_CLIENT_ID must be the numeric Discord application ID")
    if not 1 <= len(values["SERVICE_OAUTH_CLIENT_SECRET"]) <= 1024:
        raise ValueError("invalid OAuth client secret length")
    return values


def create_private_file(path: Path, contents: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(contents)
        stream.flush()
        os.fsync(stream.fileno())


def command(args: argparse.Namespace) -> None:
    state = args.state_dir.expanduser().absolute()
    if args.action == "init":
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        private_directory(state)
        keygen = TARGET / "native_issuer_keygen"
        if not keygen.is_file():
            raise ValueError("native_issuer_keygen missing: build the two server binaries via shared FIFO wrapper")
        import subprocess
        subprocess.run([str(keygen), str(state)], check=True)
        create_private_file(state / "oauth.env", b"# Discord Developer Portal > OAuth2; configure redirect below\nSERVICE_OAUTH_CLIENT_ID=\nSERVICE_OAUTH_CLIENT_SECRET=\n")
        print(f"Private issuer initialized in {state}")
        print(f"Register redirect: http://127.0.0.1:{PORT}/v1/identity/callback")
        print("Edit oauth.env locally (chmod 0600). Never paste the secret into chat.")
        return

    private_directory(state)
    key = state / "issuer.ed25519.pk8"
    private_regular(key)
    pin = read_hex(state / "issuer-public.hex")
    audience = read_hex(state / "audience.hex")
    if args.action in {"check", "serve"}:
        credentials = read_oauth(state / "oauth.env")
    else:
        credentials = {}
    if args.action == "check":
        print("Issuer files: protected; audience and pin: valid; OAuth config: present")
        print(f"Registered redirect must equal: http://127.0.0.1:{PORT}/v1/identity/callback")
        print("This does not check Discord credentials or prove successful OAuth.")
        return
    if args.action == "serve":
        binary = TARGET / "native_signalling"
        env = os.environ.copy()
        env.update(credentials)
        env.update({
            "SERVICE_BIND_ADDR": f"127.0.0.1:{PORT}",
            "SERVICE_SIGNING_PKCS8_FILE": str(key),
            "SERVICE_CALLBACK_URL": f"http://127.0.0.1:{PORT}/v1/identity/callback",
            "SERVICE_BASE_URL": f"http://127.0.0.1:{PORT}/",
            "SERVICE_OAUTH_DIAGNOSTICS": "1",
        })
        if not binary.is_file():
            raise ValueError("native_signalling missing: build the server via shared FIFO wrapper")
        print("Starting Native issuer on localhost only (Ctrl+C to stop).", flush=True)
        os.execve(binary, [str(binary)], env)
    if args.action == "client":
        binary = APP / "run-native.sh"
        try:
            with socket.create_connection(("127.0.0.1", PORT), timeout=1):
                pass
        except OSError as error:
            raise ValueError("Native issuer is not listening on localhost; first run 'serve' in another terminal") from error
        env = os.environ.copy()
        env.update({
            "DISCORD_NATIVE_SIGNALLING_URL": f"http://127.0.0.1:{PORT}/",
            "DISCORD_NATIVE_ISSUER_PUBLIC_KEY": pin,
            "DISCORD_NATIVE_ISSUER_AUDIENCE": audience,
        })
        print("Starting normal Native app with pinned local issuer; OAuth is still required.", flush=True)
        os.execve(binary, [str(binary), "--live"], env)


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("init", "check", "serve", "client"))
    default_state = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local/state"))) / "discord-native/issuer"
    parser.add_argument("--state-dir", type=Path, default=default_state)
    arguments = parser.parse_args()
    try:
        command(arguments)
    except (OSError, ValueError) as error:
        print(f"native-issuer-local: {error}", file=sys.stderr)
        return 1
    except __import__("subprocess").CalledProcessError as error:
        print(f"native-issuer-local: keygen failed (exit {error.returncode})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

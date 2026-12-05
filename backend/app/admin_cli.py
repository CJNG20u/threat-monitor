"""Headless administrator recovery commands for local-auth deployments."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
import uuid

from .auth import hash_password, valid_username, validate_password_strength
from .config import Settings
from .database import Database, now_ms


def _password(username: str) -> str:
    supplied = os.environ.get("XLAB_ADMIN_PASSWORD", "")
    if supplied:
        value = supplied
    else:
        if not sys.stdin.isatty():
            raise SystemExit(
                "Set XLAB_ADMIN_PASSWORD or run interactively to enter a password"
            )
        first = getpass.getpass("New password: ")
        second = getpass.getpass("Confirm password: ")
        if first != second:
            raise SystemExit("Passwords do not match")
        value = first
    error = validate_password_strength(value, username)
    if error:
        raise SystemExit(error)
    return value


async def _run(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    db = Database(settings.db_path)
    await db.initialize()
    try:
        if not valid_username(args.username):
            raise SystemExit(
                "Username must be 3-64 characters using letters, numbers, . _ @ or -"
            )
        if args.command == "create-admin":
            count = int(await db.scalar("SELECT COUNT(*) FROM dashboard_users", default=0) or 0)
            if count > 0:
                raise SystemExit("An administrator already exists; use reset-password")
            password = _password(args.username)
            now = now_ms()
            await db.execute(
                "INSERT INTO dashboard_users "
                "(id, username, display_name, role, password_hash, created_at_ms, updated_at_ms) "
                "VALUES (?, ?, ?, 'admin', ?, ?, ?)",
                (
                    uuid.uuid4().hex,
                    args.username,
                    args.display_name or args.username,
                    hash_password(password),
                    now,
                    now,
                ),
            )
            # The setup token is no longer useful once an administrator exists.
            token_path = settings.db_path.parent / "setup-token"
            try:
                token_path.unlink()
            except OSError:
                pass
            print(f"Administrator created: {args.username}")
            return 0

        if args.command == "reset-password":
            user = await db.fetchone(
                "SELECT id FROM dashboard_users WHERE username=? COLLATE NOCASE",
                (args.username,),
            )
            if user is None:
                raise SystemExit("Administrator not found")
            password = _password(args.username)
            now = now_ms()
            await db.execute(
                "UPDATE dashboard_users SET password_hash=?, updated_at_ms=? WHERE id=?",
                (hash_password(password), now, user["id"]),
            )
            await db.execute(
                "UPDATE dashboard_sessions SET revoked_at_ms=? "
                "WHERE user_id=? AND revoked_at_ms IS NULL",
                (now, user["id"]),
            )
            print(f"Password reset and sessions revoked: {args.username}")
            return 0
        raise SystemExit("Unknown command")
    finally:
        await db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app")
    sub = parser.add_subparsers(dest="command", required=True)
    create = sub.add_parser("create-admin", help="create the first local administrator")
    create.add_argument("--username", default="admin")
    create.add_argument("--display-name", default="")
    reset = sub.add_parser("reset-password", help="reset a local administrator password")
    reset.add_argument("--username", default="admin")
    args = parser.parse_args(argv)
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())

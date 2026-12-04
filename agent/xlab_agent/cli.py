"""Agent command line interface."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from pathlib import Path

from . import __version__
from .client import AgentClient, AgentHttpError, AgentNetworkError
from .config import AgentConfig, ConfigError, load_config
from .service import AgentService

logger = logging.getLogger("xlab_agent")


def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
    )


def _write_token(path: Path, token: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, token.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def command_enroll(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        logger.error("configuration error: %s", exc)
        return 2
    if args.server:
        config.server_url = args.server.rstrip("/")
    try:
        config.validate()
    except ConfigError as exc:
        logger.error("configuration error: %s", exc)
        return 2
    token = os.environ.get("XLAB_ENROLLMENT_TOKEN", "")
    if not token:
        logger.error("an enrollment token is required in XLAB_ENROLLMENT_TOKEN")
        return 2
    client = AgentClient(config)
    try:
        result = client.enroll(
            enrollment_token=token,
            hostname=os.uname().nodename,
            os_name=_os_name(),
            kernel=os.uname().release,
        )
    except AgentHttpError as exc:
        logger.error("enrollment failed: %s", exc)
        return 1
    except AgentNetworkError as exc:
        logger.error("enrollment failed: %s", exc)
        return 1
    agent_token = str(result.get("agent_token") or "")
    if not agent_token:
        logger.error("central server did not return an agent credential")
        return 1
    _write_token(config.token_path, agent_token)
    logger.info(
        "enrolled server_id=%s name=%s credential=%s",
        result.get("server_id"),
        result.get("server_name"),
        config.token_path,
    )
    return 0


def _os_name() -> str:
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if line.startswith("PRETTY_NAME="):
                return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "Linux"


def command_run(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        logger.error("configuration error: %s", exc)
        return 2
    service = AgentService(config)

    def stop_handler(signum, frame):  # noqa: ARG001
        logger.info("shutdown signal received")
        service.request_stop()

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    service.run_forever()
    return 0


def command_check(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        logger.error("configuration error: %s", exc)
        return 2
    logger.info("configuration valid for %s", config.server_url)
    if not config.token_path.exists():
        logger.warning("agent credential file not found: %s", config.token_path)
    return 0


def command_status(args: argparse.Namespace) -> int:
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        logger.error("configuration error: %s", exc)
        return 2
    from .queue import PersistentQueue

    queue = PersistentQueue(
        config.state_dir,
        max_events=config.queue_max_events,
        max_bytes=config.queue_max_bytes,
        max_quarantine_events=config.max_quarantine_events,
        max_quarantine_bytes=config.max_quarantine_bytes,
    )
    try:
        stats = queue.stats()
    finally:
        queue.close()
    print(f"server_url: {config.server_url}")
    print(f"credential_present: {config.token_path.exists()}")
    print(f"queued_events: {stats['events']}")
    print(f"queued_bytes: {stats['bytes']}")
    print(f"quarantined_events: {stats['quarantine_events']}")
    print(f"dropped_total: {stats['dropped_total']}")
    print(f"rejected_total: {stats['rejected_total']}")
    print(f"delivery_failures: {stats['delivery_failures']}")
    print(f"last_delivery_ms: {stats['last_delivery_ms']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xlab-agent", description="xLab Threat Monitor read-only agent")
    parser.add_argument("--version", action="version", version=f"xlab-agent {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    enroll = subparsers.add_parser("enroll", help="exchange a one-time enrollment token for an agent credential")
    enroll.add_argument("--config", default="/etc/xlab-agent/config.yaml")
    enroll.add_argument("--server", help="override central server URL")
    enroll.set_defaults(func=command_enroll)

    run = subparsers.add_parser("run", help="run the collector service")
    run.add_argument("--config", default="/etc/xlab-agent/config.yaml")
    run.add_argument("--verbose", action="store_true")
    run.set_defaults(func=command_run)

    check = subparsers.add_parser("check-config", help="validate the configuration")
    check.add_argument("--config", default="/etc/xlab-agent/config.yaml")
    check.set_defaults(func=command_check)

    status = subparsers.add_parser("status", help="show local queue status")
    status.add_argument("--config", default="/etc/xlab-agent/config.yaml")
    status.set_defaults(func=command_status)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(getattr(args, "verbose", False))
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())

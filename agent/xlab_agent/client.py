"""HTTPS client for central agent ingestion APIs."""

from __future__ import annotations

import json
import logging
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from . import __version__
from .config import AgentConfig

logger = logging.getLogger(__name__)


class AgentHttpError(Exception):
    def __init__(self, status: int, message: str, retry_after: int = 0) -> None:
        super().__init__(message)
        self.status = status
        self.retry_after = max(0, retry_after)


class AgentNetworkError(Exception):
    pass


def load_token(config: AgentConfig) -> str:
    try:
        token = config.token_path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise AgentHttpError(401, "Agent credential file is missing or unreadable") from exc
    if not token:
        raise AgentHttpError(401, "Agent credential file is empty")
    return token


class AgentClient:
    def __init__(self, config: AgentConfig) -> None:
        self.config = config
        self.base_url = config.server_url.rstrip("/")
        self.timeout = config.request_timeout_seconds
        self._ssl_context: Optional[ssl.SSLContext] = None

    def _context(self) -> ssl.SSLContext:
        if self._ssl_context is not None:
            return self._ssl_context
        cafile = self.config.tls_ca_file or None
        context = ssl.create_default_context(cafile=cafile)
        # Certificate and hostname verification are mandatory.
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.config.tls_client_cert_file and self.config.tls_client_key_file:
            context.load_cert_chain(
                certfile=self.config.tls_client_cert_file,
                keyfile=self.config.tls_client_key_file,
            )
        self._ssl_context = context
        return context

    def _request(
        self,
        path: str,
        payload: Dict[str, Any],
        token: Optional[str],
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"xlab-agent/{__version__}",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(
                request,
                timeout=timeout or self.timeout,
                context=self._context() if url.startswith("https://") else None,
            ) as response:
                raw = response.read()
                if not raw:
                    return {}
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            retry_after = 0
            try:
                retry_after = int(exc.headers.get("Retry-After", "0") or 0)
            except (TypeError, ValueError, AttributeError):
                retry_after = 0
            detail = ""
            try:
                body_text = exc.read().decode("utf-8", "replace")
                parsed = json.loads(body_text)
                detail = str(parsed.get("detail") or parsed.get("message") or "")[:300]
            except (ValueError, OSError, AttributeError):
                detail = ""
            raise AgentHttpError(exc.code, detail or f"HTTP {exc.code}", retry_after) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AgentNetworkError(f"central server unreachable: {exc}") from exc
        except ValueError as exc:
            raise AgentNetworkError("central server returned invalid JSON") from exc

    def enroll(
        self,
        enrollment_token: str,
        hostname: str,
        os_name: str,
        kernel: str,
    ) -> Dict[str, Any]:
        return self._request(
            "/api/agent/enroll",
            {
                "enrollment_token": enrollment_token,
                "agent_version": __version__,
                "hostname": hostname,
                "os": os_name,
                "kernel": kernel,
            },
            token=None,
            timeout=30,
        )

    def post_events(self, events: list[Dict[str, Any]]) -> Dict[str, Any]:
        token = load_token(self.config)
        return self._request(
            "/api/agent/events",
            {"events": events, "agent_version": __version__},
            token=token,
        )

    def heartbeat(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        token = load_token(self.config)
        return self._request("/api/agent/heartbeat", payload, token=token)

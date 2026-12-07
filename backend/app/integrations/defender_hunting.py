#!/usr/bin/env python3
"""Microsoft Defender XDR Advanced Hunting & Timeline CLI / Client (apiproxy).

Executes KQL queries against Microsoft Defender XDR's internal portal proxy endpoint:
  https://security.microsoft.com/apiproxy/hunting/huntingQueryExecutorService/queryExecutor/v1/external?useFanOut=false
and optionally fetches/merges Device & Identity Timeline events (from the Defender XDR
Timeline apiproxy endpoints or local *_timeline.jsonl[.gz] files) into a unified output.

Authentication methods (ported from timeline-downloader):
  1. OAuth 2.0 Refresh Token (--refresh-token / MDE_REFRESH_TOKEN)
  2. ESTS Persistent Cookie (--ests-cookie / MDE_ESTS_COOKIE)
  3. Direct Portal Session Cookies (--sccauth & --xsrf-token / MDE_SCCAUTH & MDE_XSRF_TOKEN)
"""

from __future__ import annotations

import abc
import argparse
import concurrent.futures
import csv
import glob
import gzip
import hashlib
import html
import io
import json
import logging
import os
import random
import re
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, TextIO

import requests
from requests.adapters import HTTPAdapter

# Constants matching timeline-downloader (internal/auth & internal/api)
DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0"
)
DEFAULT_CLIENT_ID = "1fec8e78-bce4-4aaf-ab1b-5451cc387264"  # Microsoft Teams
SECURITY_CENTER_RESOURCE_ID = "80ccca67-54bd-44ab-8625-4b79c4dc7775"
DEFAULT_SCOPE = f"{SECURITY_CENTER_RESOURCE_ID}/.default offline_access"

BASE_URL = "https://security.microsoft.com"
LOGIN_BOOTSTRAP_URL = "https://login.microsoftonline.com/error"
HUNTING_ENDPOINT_PATH = (
    "/apiproxy/hunting/huntingQueryExecutorService/queryExecutor/v1/external"
)
DEFAULT_QUERY_ORIGIN = "User"

# Device & Identity Timeline API paths (ported from internal/api/devices.go & identity.go)
TIMELINE_API_PREFIX = "/apiproxy/mtp/mdeTimelineExperience"
MACHINE_SEARCH_URL = "/apiproxy/mtp/ndr/machines"
MACHINE_GET_URL = "/apiproxy/mtp/getMachine/machines"

IDENTITY_SEARCH_URL = "/apiproxy/mdi/identity/userapiservice/identities"
IDENTITY_RESOLVE_URL = "/apiproxy/mdi/identity/userapiservice/user/resolve"
IDENTITY_TIMELINE_URL = "/apiproxy/mdi/identity/userapiservice/timeline/mtp"
IDENTITY_MAX_PAGE_SIZE = 1000
IDENTITY_MAX_SKIP = 9000

MACHINE_ID_PATTERN = re.compile(r"^[a-fA-F0-9]{40}$")

TOKEN_REFRESH_BUFFER_SECONDS = 300  # 5 minutes
XSRF_TTL_SECONDS = 300  # 5 minutes
XSRF_REFRESH_BUFFER_SECONDS = 30  # 30 seconds

DEFENDER_HUNTING_TABLES = (
    "DeviceEvents",
    "DeviceFileCertificateInfo",
    "DeviceFileEvents",
    "DeviceImageLoadEvents",
    "DeviceInfo",
    "DeviceLogonEvents",
    "DeviceNetworkEvents",
    "DeviceNetworkInfo",
    "DeviceProcessEvents",
    "DeviceRegistryEvents",
    "DisruptionAndResponseEvents",
)

logger = logging.getLogger("advanced_hunting")


# ============================================================================
# Exceptions
# ============================================================================


class HuntingError(Exception):
    """Base exception for Advanced Hunting errors."""


class AuthenticationError(HuntingError):
    """Raised when authentication or credential refresh fails."""


class RefreshTokenError(AuthenticationError):
    """Raised when Azure AD OAuth2 refresh token exchange fails."""

    def __init__(
        self,
        error_code: str,
        description: str,
        status_code: int,
        error_codes: list[int] | None = None,
    ) -> None:
        self.error_code = error_code
        self.description = description
        self.status_code = status_code
        self.error_codes = error_codes or []
        super().__init__(f"refresh token error ({error_code}): {description}")


class ESTSAuthError(AuthenticationError):
    """Raised when ESTS cookie OIDC session establishment fails."""

    def __init__(
        self, error_code: str, message: str, needs_action: str = ""
    ) -> None:
        self.error_code = error_code
        self.needs_action = needs_action
        full_msg = f"ESTS auth error ({error_code}): {message}"
        if needs_action:
            full_msg = f"{full_msg}. Action: {needs_action}"
        super().__init__(full_msg)


class APIError(HuntingError):
    """Raised on HTTP errors from the Defender XDR API."""

    def __init__(
        self,
        status_code: int,
        message: str,
        retryable: bool = False,
        fatal: bool = False,
        retry_after: float | None = None,
    ) -> None:
        self.status_code = status_code
        self.retryable = retryable
        self.fatal = fatal
        self.retry_after = retry_after
        super().__init__(message)


# ============================================================================
# Authenticators (ported from internal/auth/)
# ============================================================================


class Authenticator(abc.ABC):
    """Interface for adding authentication headers/cookies to requests."""

    @abc.abstractmethod
    def authenticate(self, req: requests.PreparedRequest | requests.Request) -> None:
        """Mutate outgoing request with credentials (headers and/or cookies)."""

    @abc.abstractmethod
    def force_refresh(self) -> None:
        """Force refresh of cached credentials (e.g., after a 401 response)."""


class RefreshTokenAuthenticator(Authenticator):
    """OAuth 2.0 refresh token authenticator with automatic rotation and expiry buffer."""

    def __init__(
        self,
        tenant_id: str,
        refresh_token: str,
        client_id: str = DEFAULT_CLIENT_ID,
        timeout: float = 30.0,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        if not tenant_id:
            raise ValueError("tenant_id is required for refresh token authentication")
        if not refresh_token:
            raise ValueError("refresh_token is required")

        self._lock = threading.RLock()
        self.tenant_id = tenant_id
        self.client_id = client_id or DEFAULT_CLIENT_ID
        self._refresh_token = refresh_token
        self.timeout = timeout
        self.user_agent = user_agent

        self._access_token: str = ""
        self._expires_at: float = 0.0
        self._session = requests.Session()

    @property
    def refresh_token(self) -> str:
        with self._lock:
            return self._refresh_token

    def get_token(self) -> str:
        with self._lock:
            if (
                self._access_token
                and (time.monotonic() + TOKEN_REFRESH_BUFFER_SECONDS) < self._expires_at
            ):
                return self._access_token
            return self._refresh_access_token_locked()

    def force_refresh(self) -> None:
        with self._lock:
            self._expires_at = 0.0
            self._refresh_access_token_locked()

    def authenticate(self, req: requests.Request) -> None:
        token = self.get_token()
        req.headers["Authorization"] = f"Bearer {token}"

    def _refresh_access_token_locked(self) -> str:
        token_url = (
            f"https://login.microsoftonline.com/"
            f"{urllib.parse.quote(self.tenant_id)}/oauth2/v2.0/token"
        )
        data = {
            "grant_type": "refresh_token",
            "client_id": self.client_id,
            "refresh_token": self._refresh_token,
            "scope": DEFAULT_SCOPE,
        }
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": self.user_agent,
        }

        logger.debug("Refreshing OAuth access token via %s", token_url)
        try:
            resp = self._session.post(
                token_url, data=data, headers=headers, timeout=self.timeout
            )
        except requests.RequestException as exc:
            raise AuthenticationError(f"failed to execute token request: {exc}") from exc

        if resp.status_code != 200:
            try:
                err_json = resp.json()
                raise RefreshTokenError(
                    error_code=err_json.get("error", "unknown_error"),
                    description=err_json.get("error_description", resp.text),
                    status_code=resp.status_code,
                    error_codes=err_json.get("error_codes"),
                )
            except ValueError as exc:
                raise AuthenticationError(
                    f"token refresh failed (status {resp.status_code}): {resp.text}"
                ) from exc

        try:
            token_resp = resp.json()
        except ValueError as exc:
            raise AuthenticationError(f"failed to parse token response: {exc}") from exc

        access_token = token_resp.get("access_token", "")
        if not access_token:
            raise AuthenticationError("token response missing access_token")

        expires_in = int(token_resp.get("expires_in", 3600))
        self._access_token = access_token
        self._expires_at = time.monotonic() + expires_in

        new_refresh = token_resp.get("refresh_token")
        if new_refresh:
            self._refresh_token = new_refresh

        logger.debug("Access token acquired (expires in %ds)", expires_in)
        return self._access_token


class ESTSAuthenticator(Authenticator):
    """Cookie-based authenticator using the ESTSAUTHPERSISTENT browser cookie.

    Performs the full OIDC form_post exchange (including MCAS intermediate redirect
    handling) to obtain ``sccauth`` and ``xsrf-token`` session cookies for
    ``security.microsoft.com``.
    """

    def __init__(
        self,
        ests_cookie: str,
        tenant_id: str = "",
        timeout: float = 60.0,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        if not ests_cookie:
            raise ValueError("ests_cookie is required for ESTS authentication")

        self._lock = threading.RLock()
        self.ests_cookie = ests_cookie
        self.tenant_id = tenant_id
        self.timeout = timeout
        self.user_agent = user_agent

        self._sccauth_value: str = ""
        self._xsrf_cookie_val: str = ""
        self._xsrf_token: str = ""
        self._xsrf_expires_at: float = 0.0
        self._initialized: bool = False

    def authenticate(self, req: requests.Request) -> None:
        with self._lock:
            needs_refresh = (
                not self._initialized
                or not self._xsrf_token
                or (time.monotonic() + XSRF_REFRESH_BUFFER_SECONDS) >= self._xsrf_expires_at
            )
            if needs_refresh:
                self._refresh_session_locked()

            if req.cookies is None:
                req.cookies = {}
            req.cookies["sccauth"] = self._sccauth_value
            req.cookies["xsrf-token"] = self._xsrf_cookie_val
            req.headers["X-XSRF-TOKEN"] = self._xsrf_token

    def force_refresh(self) -> None:
        with self._lock:
            self._xsrf_expires_at = 0.0
            self._refresh_session_locked()

    def _portal_url(self) -> str:
        url = f"{BASE_URL}/"
        if self.tenant_id:
            url = f"{url}?tid={urllib.parse.quote(self.tenant_id)}"
        return url

    def _refresh_session_locked(self) -> None:
        if (
            self._initialized
            and self._xsrf_token
            and (time.monotonic() + XSRF_REFRESH_BUFFER_SECONDS) < self._xsrf_expires_at
        ):
            return

        if not self._initialized:
            self._establish_session_locked()
            return

        logger.debug("Refreshing existing security.microsoft.com XSRF session")
        session = requests.Session()
        session.cookies.set(
            "sccauth", self._sccauth_value, domain="security.microsoft.com", path="/"
        )
        session.cookies.set(
            "xsrf-token", self._xsrf_cookie_val, domain="security.microsoft.com", path="/"
        )

        try:
            resp = session.get(
                self._portal_url(),
                headers={"User-Agent": self.user_agent},
                timeout=self.timeout,
            )
            resp.close()
        except requests.RequestException as exc:
            raise AuthenticationError(f"failed to refresh ESTS session: {exc}") from exc

        try:
            self._extract_cookies_from_session(session)
        except ESTSAuthError:
            logger.debug("Session cookie refresh incomplete; re-establishing full OIDC session")
            self._initialized = False
            self._establish_session_locked()

    def _establish_session_locked(self) -> None:
        logger.debug("Establishing OIDC session with ESTSAUTHPERSISTENT cookie")
        session = requests.Session()
        headers = {"User-Agent": self.user_agent}

        try:
            resp = session.get(LOGIN_BOOTSTRAP_URL, headers=headers, timeout=self.timeout)
            resp.close()
        except requests.RequestException as exc:
            raise AuthenticationError(f"failed to bootstrap session: {exc}") from exc

        session.cookies.set(
            "ESTSAUTHPERSISTENT",
            self.ests_cookie,
            domain="login.microsoftonline.com",
            path="/",
        )

        portal_url = self._portal_url()
        try:
            resp = session.get(portal_url, headers=headers, timeout=self.timeout)
            body_text = resp.text
            resp.close()
        except requests.RequestException as exc:
            raise AuthenticationError(f"failed to initiate OIDC auth flow: {exc}") from exc

        if self._is_mcas_response(body_text):
            logger.debug("Detected intermediate MCAS redirect form; completing MCAS step")
            body_text = self._handle_mcas_flow(session, body_text)

        form_data = self._parse_oidc_form(body_text)

        post_headers = {
            "User-Agent": self.user_agent,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            resp = session.post(
                portal_url, data=form_data, headers=post_headers, timeout=self.timeout
            )
            resp.close()
        except requests.RequestException as exc:
            raise AuthenticationError(f"failed to exchange OIDC tokens: {exc}") from exc

        self._extract_cookies_from_session(session)
        self._initialized = True
        logger.debug("OIDC session established successfully")

    @staticmethod
    def _is_mcas_response(body_text: str) -> bool:
        return bool(
            re.search(r"""<form[^>]+action=["'][^"']*\.access\.mcas\.ms[^"']*["']""", body_text)
        )

    def _handle_mcas_flow(self, session: requests.Session, body_text: str) -> str:
        action_match = re.search(
            r"""<form[^>]+action=["']([^"']*\.access\.mcas\.ms[^"']*)["']""", body_text
        )
        if not action_match:
            raise ESTSAuthError(
                "mcas_parse_error", "Failed to extract MCAS action URL from response"
            )
        mcas_action_url = html.unescape(action_match.group(1))

        id_token = self._extract_input_field(body_text, "id_token")
        if id_token is None:
            raise ESTSAuthError(
                "mcas_parse_error", "Failed to extract id_token from MCAS form"
            )

        post_headers = {
            "User-Agent": self.user_agent,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            resp = session.post(
                mcas_action_url,
                data={"id_token": id_token},
                headers=post_headers,
                timeout=self.timeout,
            )
            text = resp.text
            resp.close()
            return text
        except requests.RequestException as exc:
            raise AuthenticationError(f"failed to complete MCAS flow: {exc}") from exc

    @staticmethod
    def _extract_input_field(body_text: str, field_name: str) -> str | None:
        escaped = re.escape(field_name)
        match = re.search(
            rf"""<input[^>]+name=["']{escaped}["'][^>]+value=["']([^"']*)["']""",
            body_text,
        )
        if not match:
            match = re.search(
                rf"""<input[^>]+value=["']([^"']*)["'][^>]+name=["']{escaped}["']""",
                body_text,
            )
        if not match:
            return None
        return html.unescape(match.group(1))

    def _parse_oidc_form(self, body_text: str) -> dict[str, str]:
        if not re.search(r"""<input[^>]+name=["']code["']""", body_text):
            err_match = re.search(r'"sErrorCode"\s*:\s*"(\d+)"', body_text)
            if err_match:
                err_code = err_match.group(1)
                if err_code == "50058":
                    raise ESTSAuthError(
                        error_code="50058",
                        message="Session information is not sufficient for single-sign-on",
                        needs_action=(
                            "Use an incognito/private browsing session to obtain a new "
                            "ESTSAUTHPERSISTENT cookie"
                        ),
                    )
                raise ESTSAuthError(
                    error_code=err_code, message="Authentication flow failed"
                )
            raise ESTSAuthError(
                error_code="invalid_response",
                message="OIDC form not found in response - cookie may be invalid or expired",
                needs_action="Obtain a new ESTSAUTHPERSISTENT cookie from your browser",
            )

        required_fields = ["code", "id_token", "state", "session_state", "correlation_id"]
        form_data: dict[str, str] = {}
        for field_name in required_fields:
            value = self._extract_input_field(body_text, field_name)
            if value is None:
                raise ESTSAuthError(
                    error_code="missing_field",
                    message=f"Required field '{field_name}' not found in OIDC response",
                )
            form_data[field_name] = value

        return form_data

    def _extract_cookies_from_session(self, session: requests.Session) -> None:
        found_sccauth = False
        found_xsrf = False

        for cookie in session.cookies:
            domain = (cookie.domain or "").lstrip(".").lower()
            if domain and not domain.endswith("security.microsoft.com"):
                continue

            name_lower = cookie.name.lower()
            if name_lower == "sccauth" and cookie.value:
                self._sccauth_value = cookie.value
                found_sccauth = True
            elif name_lower == "xsrf-token" and cookie.value:
                self._xsrf_cookie_val = cookie.value
                self._xsrf_token = urllib.parse.unquote(cookie.value)
                self._xsrf_expires_at = time.monotonic() + XSRF_TTL_SECONDS
                found_xsrf = True

        if not found_sccauth:
            raise ESTSAuthError(
                error_code="missing_cookie",
                message="sccauth cookie not found after authentication",
                needs_action="Obtain a new ESTSAUTHPERSISTENT cookie from your browser",
            )
        if not found_xsrf:
            raise ESTSAuthError(
                error_code="missing_cookie",
                message="xsrf-token cookie not found after authentication",
                needs_action="Obtain a new ESTSAUTHPERSISTENT cookie from your browser",
            )


class SessionCookieAuthenticator(Authenticator):
    """Direct portal session authenticator using ``sccauth`` and ``xsrf-token``."""

    def __init__(self, sccauth: str, xsrf_token: str) -> None:
        if not sccauth or not xsrf_token:
            raise ValueError("Both sccauth and xsrf_token are required")
        self.sccauth = sccauth
        self.xsrf_cookie_val = xsrf_token
        self.xsrf_header_val = urllib.parse.unquote(xsrf_token)

    def authenticate(self, req: requests.Request) -> None:
        if req.cookies is None:
            req.cookies = {}
        req.cookies["sccauth"] = self.sccauth
        req.cookies["xsrf-token"] = self.xsrf_cookie_val
        req.headers["X-XSRF-TOKEN"] = self.xsrf_header_val

    def force_refresh(self) -> None:
        raise AuthenticationError(
            "Direct sccauth/xsrf-token session cookies cannot be refreshed automatically; "
            "provide --ests-cookie or --refresh-token for automatic refresh"
        )


# ============================================================================
# Backoff & Advanced Hunting Client (ported from internal/backoff & internal/api)
# ============================================================================


@dataclass
class BackoffConfig:
    initial_interval: float = 5.0
    max_interval: float = 60.0
    multiplier: float = 2.0
    randomization_factor: float = 0.5


@dataclass
class SchemaColumn:
    name: str
    data_type: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SchemaColumn:
        name = raw.get("Name") or raw.get("name") or raw.get("ColumnName") or ""
        dtype = (
            raw.get("Type")
            or raw.get("type")
            or raw.get("DataType")
            or raw.get("ColumnType")
            or "String"
        )
        return cls(name=str(name), data_type=str(dtype))


@dataclass
class DeviceTimelineOptions:
    generate_identity_events: bool = True
    include_identity_events: bool = True
    support_mdi_only_events: bool = True
    include_sentinel_events: bool = True
    page_size: int = 1000
    search: str = ""


@dataclass
class ResolvedDevice:
    machine_id: str
    sense_machine_id: str
    computer_dns_name: str
    sense_client_version: str
    domain: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class ResolvedIdentity:
    user_identifiers: dict[str, Any]
    display_name: str
    account_name: str
    account_domain: str
    radius_user_id: str


@dataclass
class HuntingQueryResponse:
    results: list[dict[str, Any]] = field(default_factory=list)
    schema: list[SchemaColumn] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_json(cls, data: Any) -> HuntingQueryResponse:
        if isinstance(data, list):
            return cls(results=data, schema=[], raw={"Results": data})
        if not isinstance(data, dict):
            raise HuntingError(f"Unexpected JSON response type: {type(data).__name__}")

        errors = data.get("Errors") or data.get("errors")
        error_msg = data.get("ErrorMessage") or data.get("errorMessage")
        if error_msg:
            raise HuntingError(f"Query execution failed: {error_msg}")
        if isinstance(errors, list) and errors:
            raise HuntingError(f"Query execution returned errors: {json.dumps(errors)}")

        raw_results = data.get("Results")
        if raw_results is None:
            raw_results = data.get("results", [])

        raw_schema = data.get("Schema")
        if raw_schema is None:
            raw_schema = data.get("schema", [])

        schema_cols = [
            SchemaColumn.from_dict(col)
            for col in raw_schema
            if isinstance(col, dict)
        ]

        return cls(
            results=list(raw_results) if isinstance(raw_results, list) else [],
            schema=schema_cols,
            raw=data,
        )


class AdvancedHuntingClient:
    """HTTP client for Microsoft Defender XDR apiproxy Advanced Hunting & Timelines."""

    def __init__(
        self,
        authenticator: Authenticator,
        tenant_id: str = "",
        base_url: str = BASE_URL,
        timeout: float = 300.0,
        max_retries: int = 5,
        backoff_config: BackoffConfig | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
        max_pool_size: int = 20,
    ) -> None:
        self.auth = authenticator
        self.tenant_id = tenant_id
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max(1, max_retries)
        self.backoff_config = backoff_config or BackoffConfig()
        self.user_agent = user_agent

        self._session = requests.Session()
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=max(20, max_pool_size))
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> AdvancedHuntingClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Advanced Hunting
    # ------------------------------------------------------------------

    def run_query(
        self,
        query: str,
        *,
        query_origin: str = DEFAULT_QUERY_ORIGIN,
        encoded_query_text: str | None = None,
        start_time: datetime | str | None = None,
        end_time: datetime | str | None = None,
        max_record_count: int | None = None,
        tenant_ids: list[str] | None = None,
        selected_workspaces: dict[str, list[str]] | None = None,
        use_fanout: bool = False,
        endpoint_url: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> HuntingQueryResponse:
        """Execute a KQL query against the Defender XDR Advanced Hunting apiproxy endpoint."""
        if not query or not query.strip():
            raise ValueError("KQL query must not be empty")
        if not query_origin or not query_origin.strip():
            raise ValueError("query_origin must not be empty")

        url = self._resolve_endpoint_url(endpoint_url, use_fanout=use_fanout)

        effective_end_time = (
            _format_timestamp(end_time)
            if end_time is not None
            else _format_timestamp(datetime.now(UTC))
        )
        effective_start_time = (
            _format_timestamp(start_time) if start_time is not None else None
        )

        payload: dict[str, Any] = {
            "EncodedQueryText": (
                encoded_query_text if encoded_query_text is not None else query
            ),
            "EndTime": effective_end_time,
            "MaxRecordCount": (
                int(max_record_count) if max_record_count is not None else None
            ),
            "QueryOrigin": query_origin,
            "QueryText": query,
            "StartTime": effective_start_time,
            "TenantIds": tenant_ids if tenant_ids is not None else None,
            "selectedWorkspaces": (
                selected_workspaces if selected_workspaces is not None else None
            ),
            "tenantIds": tenant_ids if tenant_ids is not None else None,
        }

        headers: dict[str, str] = {
            "m-package": "hunting",
            "m-componentname": "createHuntingUsxMsecHost",
        }
        if self.tenant_id:
            headers["tenant-id"] = self.tenant_id
        if extra_headers:
            headers.update(extra_headers)

        resp_json = self._post_with_retry(url, payload, headers=headers)
        return HuntingQueryResponse.from_json(resp_json)

    def _resolve_endpoint_url(
        self, endpoint_url: str | None, *, use_fanout: bool
    ) -> str:
        if endpoint_url:
            if endpoint_url.startswith(("http://", "https://")):
                return endpoint_url
            return f"{self.base_url}/{endpoint_url.lstrip('/')}"

        fanout_str = "true" if use_fanout else "false"
        return f"{self.base_url}{HUNTING_ENDPOINT_PATH}?useFanOut={fanout_str}"

    # ------------------------------------------------------------------
    # Device Timeline API (ported from internal/api/devices.go)
    # ------------------------------------------------------------------

    def get_device(self, machine_id: str) -> ResolvedDevice:
        path = (
            f"{MACHINE_GET_URL}?machineId={urllib.parse.quote(machine_id)}"
            f"&idType=SenseMachineId&readFromCache=true&lookingBackIndays=180"
        )
        data = self._get_with_retry(f"{self.base_url}{path}")
        if not isinstance(data, dict):
            raise HuntingError(f"Unexpected device response format for {machine_id}")

        dns_name = data.get("ComputerDnsName") or data.get("Hostname") or machine_id
        sense_ver = data.get("SenseClientVersion") or ""
        resolved_id = data.get("MachineId") or ""
        sense_id = data.get("SenseMachineId") or resolved_id

        if not sense_ver:
            raise HuntingError(f"Device {dns_name} has no SenseClientVersion")
        if not resolved_id:
            raise HuntingError(f"Device {dns_name} has no MachineId")

        return ResolvedDevice(
            machine_id=resolved_id,
            sense_machine_id=sense_id,
            computer_dns_name=dns_name,
            sense_client_version=sense_ver,
            domain=data.get("Domain") or "",
            raw=data,
        )

    def resolve_hostname(self, hostname: str) -> ResolvedDevice:
        search_path = (
            f"{MACHINE_SEARCH_URL}?hideLowFidelityDevices=true&lookingBackIndays=180"
            f"&machineSearchPrefix={urllib.parse.quote(hostname)}"
            f"&pageIndex=1&pageSize=25&sortByField=riskscore&sortOrder=Descending"
        )
        results = self._get_with_retry(f"{self.base_url}{search_path}")
        if not isinstance(results, list):
            raise HuntingError(f"Unexpected machine search response for {hostname}")

        target_lower = hostname.lower()
        exact_matches = []
        for m in results:
            if not isinstance(m, dict):
                continue
            dns = (m.get("ComputerDnsName") or "").lower()
            dom = (m.get("Domain") or "").lower()
            if dns == target_lower or (dom and dns == f"{target_lower}.{dom}"):
                exact_matches.append(m)

        candidates = (
            exact_matches if exact_matches else [m for m in results if isinstance(m, dict)]
        )
        if not candidates:
            raise HuntingError(f"No device found matching hostname: {hostname}")
        if len(candidates) > 1:
            names = [c.get("ComputerDnsName", "") for c in candidates]
            raise HuntingError(
                f"Hostname not unique: '{hostname}' matches {len(candidates)} devices: {names}"
            )

        sense_id = candidates[0].get("SenseMachineId") or candidates[0].get("MachineId")
        if not sense_id:
            raise HuntingError(f"Device matching '{hostname}' is missing SenseMachineId")
        return self.get_device(sense_id)

    def resolve_device(self, identifier: str) -> ResolvedDevice:
        ident = identifier.strip()
        if MACHINE_ID_PATTERN.match(ident):
            return self.get_device(ident)
        return self.resolve_hostname(ident)

    def download_device_timeline(
        self,
        device: str | ResolvedDevice,
        from_date: datetime | str,
        to_date: datetime | str,
        options: DeviceTimelineOptions | None = None,
    ) -> list[dict[str, Any]]:
        opts = options or DeviceTimelineOptions()
        resolved = self.resolve_device(device) if isinstance(device, str) else device
        from_dt = _ensure_utc_datetime(from_date)
        to_dt = _ensure_utc_datetime(to_date)

        # Initial request caps toDate at 7 days; pagination follows Next links up to to_dt.
        init_to_dt = min(to_dt, from_dt + timedelta(days=7))
        query_params: dict[str, str] = {
            "machineDnsName": resolved.computer_dns_name,
            "SenseClientVersion": resolved.sense_client_version,
            "generateIdentityEvents": str(opts.generate_identity_events).lower(),
            "includeIdentityEvents": str(opts.include_identity_events).lower(),
            "supportMdiOnlyEvents": str(opts.support_mdi_only_events).lower(),
            "fromDate": _format_timestamp_7digits(from_dt),
            "toDate": _format_timestamp_7digits(init_to_dt),
            "doNotUseCache": "false",
            "forceUseCache": "false",
            "pageSize": str(max(1, min(1000, opts.page_size))),
            "includeSentinelEvents": str(opts.include_sentinel_events).lower(),
            "IsScrollingForward": "true",
        }
        if opts.search:
            query_params["search"] = opts.search

        current_path = (
            f"{TIMELINE_API_PREFIX}/machines/{resolved.machine_id}/events/?"
            f"{urllib.parse.urlencode(query_params)}"
        )

        collected: list[dict[str, Any]] = []
        while current_path:
            logger.debug("Device timeline GET %s", current_path)
            timeline = self._get_with_retry(f"{self.base_url}{current_path}")
            if not isinstance(timeline, dict):
                raise HuntingError("Unexpected device timeline response payload")

            items = timeline.get("Items") or []
            for item in items:
                if not isinstance(item, dict):
                    continue
                ev_ts = extract_event_timestamp(item)
                if ev_ts is not None and (ev_ts < from_dt or ev_ts >= to_dt):
                    continue
                collected.append(item)

            next_link = timeline.get("Next") or ""
            if not next_link:
                break

            current_path = f"{TIMELINE_API_PREFIX}{next_link}"
            next_from = _parse_from_date_from_url(current_path)
            if next_from is not None and next_from > to_dt:
                logger.debug(
                    "Stopping device timeline pagination at %s (> %s)",
                    next_from.isoformat(),
                    to_dt.isoformat(),
                )
                break

        logger.debug(
            "Downloaded %d timeline event(s) for device %s",
            len(collected),
            resolved.computer_dns_name,
        )
        return collected

    # ------------------------------------------------------------------
    # Identity Timeline API (ported from internal/api/identity.go)
    # ------------------------------------------------------------------

    @staticmethod
    def _mdi_headers(tenant_id: str) -> dict[str, str]:
        headers = {"m-package": "identities"}
        if tenant_id:
            headers["tenant-id"] = tenant_id
        return headers

    def search_identity(self, search_text: str) -> list[dict[str, Any]]:
        body = {
            "PageSize": 20,
            "Skip": 0,
            "Filters": {},
            "SearchText": search_text,
        }
        resp = self._post_with_retry(f"{self.base_url}{IDENTITY_SEARCH_URL}", body)
        if not isinstance(resp, dict):
            raise HuntingError("Unexpected identity search response")
        return list(resp.get("data") or [])

    def resolve_identity(
        self, ids: dict[str, Any], tenant_id: str = ""
    ) -> ResolvedIdentity:
        effective_tid = tenant_id or self.tenant_id
        body = {
            "workloads": ["graph", "radius", "mcas", "mtp", "mdi", "sentinel"],
            "userIdentifiers": ids,
        }
        resp = self._post_with_retry(
            f"{self.base_url}{IDENTITY_RESOLVE_URL}",
            body,
            headers=self._mdi_headers(effective_tid),
        )
        if not isinstance(resp, dict):
            raise HuntingError("Unexpected identity resolve response")

        results = resp.get("results") or {}
        user_idents = dict(results.get("ids") or {})
        if not user_idents.get("tenantId") and results.get("TenantId"):
            user_idents["tenantId"] = results["TenantId"]

        radius_id = user_idents.get("radiusUserId") or ""
        acct_name = ids.get("accountName") or user_idents.get("accountName") or ""
        acct_domain = ids.get("accountDomain") or user_idents.get("accountDomain") or ""
        if not radius_id:
            raise HuntingError(f"Identity {acct_name}@{acct_domain} has no radiusUserId")

        return ResolvedIdentity(
            user_identifiers=user_idents,
            display_name=results.get("displayName") or acct_name,
            account_name=acct_name,
            account_domain=acct_domain,
            radius_user_id=radius_id,
        )

    def resolve_identity_by_search(
        self, search_text: str, tenant_id: str = ""
    ) -> ResolvedIdentity:
        matches = self.search_identity(search_text)
        if not matches:
            raise HuntingError(f"No identity found matching: {search_text}")
        if len(matches) > 1:
            names = [m.get("displayName", "") for m in matches]
            raise HuntingError(
                f"Identity search not unique: '{search_text}' matches {len(matches)} identities: {names}"
            )
        return self.resolve_identity(matches[0].get("ids") or {}, tenant_id=tenant_id)

    def download_identity_timeline(
        self,
        identity: str | ResolvedIdentity,
        from_date: datetime | str,
        to_date: datetime | str,
        page_size: int = IDENTITY_MAX_PAGE_SIZE,
    ) -> list[dict[str, Any]]:
        resolved = (
            self.resolve_identity_by_search(identity)
            if isinstance(identity, str)
            else identity
        )
        from_dt = _ensure_utc_datetime(from_date)
        to_dt = _ensure_utc_datetime(to_date)
        effective_page_size = max(1, min(page_size, IDENTITY_MAX_PAGE_SIZE))

        current_to = to_dt
        skip = 0
        batch_min_time: datetime | None = None
        boundary_count = 0
        prev_batch_min_time: datetime | None = None

        tid = resolved.user_identifiers.get("tenantId") or self.tenant_id
        headers = self._mdi_headers(tid)
        collected: list[dict[str, Any]] = []

        while True:
            req_body = {
                "count": effective_page_size,
                "skip": skip,
                "userIdentifiers": resolved.user_identifiers,
                "filters": {
                    "Timeframe": {
                        "between": [int(from_dt.timestamp()), int(current_to.timestamp())]
                    }
                },
            }
            resp = self._post_with_retry(
                f"{self.base_url}{IDENTITY_TIMELINE_URL}",
                req_body,
                headers=headers,
            )
            if not isinstance(resp, dict):
                raise HuntingError("Unexpected identity timeline response")

            data = resp.get("data") or []
            for item in data:
                if not isinstance(item, dict):
                    continue
                cleaned = dict(item)
                cleaned.pop("Id", None)
                cleaned.pop("RowNumber", None)

                ev_ts = extract_event_timestamp(cleaned)
                if ev_ts is None:
                    continue

                collected.append(cleaned)
                if batch_min_time is None or ev_ts < batch_min_time:
                    batch_min_time = ev_ts
                    boundary_count = 1
                elif ev_ts == batch_min_time:
                    boundary_count += 1

            if len(data) < effective_page_size:
                break

            next_skip = skip + len(data)
            if next_skip > IDENTITY_MAX_SKIP:
                if batch_min_time is None:
                    break

                if prev_batch_min_time is not None and batch_min_time == prev_batch_min_time:
                    logger.warning(
                        "Identity timeline hit >10000 events at %s; advancing past second",
                        batch_min_time.isoformat(),
                    )
                    current_to = batch_min_time
                    skip = 0
                    prev_batch_min_time = None
                    batch_min_time = None
                    boundary_count = 0
                    continue

                if boundary_count > 0:
                    del collected[-boundary_count:]

                current_to = batch_min_time + timedelta(seconds=1)
                skip = 0
                prev_batch_min_time = batch_min_time
                batch_min_time = None
                boundary_count = 0
                continue

            skip = next_skip

        logger.debug(
            "Downloaded %d timeline event(s) for identity %s",
            len(collected),
            resolved.display_name,
        )
        return collected

    # ------------------------------------------------------------------
    # Low-level HTTP + Retry / Backoff
    # ------------------------------------------------------------------

    def _request_once(
        self,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        body_bytes = (
            json.dumps(payload, separators=(",", ":")).encode("utf-8")
            if payload is not None
            else None
        )

        def build_prepared() -> requests.PreparedRequest:
            req_headers = {
                "User-Agent": self.user_agent,
                "Accept": "application/json",
                "Content-Type": "application/json",
                **(headers or {}),
            }
            req = requests.Request(
                method=method,
                url=url,
                data=body_bytes,
                headers=req_headers,
                cookies={},
            )
            self.auth.authenticate(req)
            return self._session.prepare_request(req)

        try:
            prepared = build_prepared()
        except AuthenticationError as exc:
            raise APIError(401, f"authentication failed: {exc}", fatal=True) from exc

        logger.debug("%s %s", method, url)
        try:
            resp = self._session.send(prepared, timeout=self.timeout)
        except requests.RequestException as exc:
            raise APIError(0, f"request failed: {exc}", retryable=True) from exc

        logger.debug("Response status: %d", resp.status_code)

        if resp.status_code == 401:
            resp.close()
            logger.debug("Received 401 Unauthorized; forcing credential refresh")
            try:
                self.auth.force_refresh()
                prepared = build_prepared()
            except AuthenticationError as exc:
                raise APIError(
                    401, f"auth refresh failed: {exc}", retryable=False, fatal=True
                ) from exc

            try:
                resp = self._session.send(prepared, timeout=self.timeout)
            except requests.RequestException as exc:
                raise APIError(0, f"retry request failed: {exc}", retryable=True) from exc

            if resp.status_code == 401:
                body_preview = resp.text
                resp.close()
                raise APIError(
                    401,
                    f"authentication failed after refresh (status 401): {body_preview}",
                    retryable=False,
                    fatal=True,
                )

        return self._handle_response(resp)

    @staticmethod
    def _parse_retry_after(resp: requests.Response) -> float | None:
        val = resp.headers.get("Retry-After")
        if not val:
            return None
        try:
            return max(0.0, float(val))
        except ValueError:
            return None

    def _handle_response(self, resp: requests.Response) -> Any:
        try:
            status = resp.status_code
            if status == 429 or status >= 500:
                retry_after = self._parse_retry_after(resp)
                raise APIError(
                    status,
                    f"API error (status {status}): {resp.text}",
                    retryable=True,
                    retry_after=retry_after,
                )

            # Handle stealth rate limit on device timeline (from internal/api/client.go)
            if status == 403 and "User is not exposed to machine" in resp.text:
                raise APIError(
                    status,
                    f"API error (status {status}): {resp.text}",
                    retryable=True,
                )

            if status >= 400:
                raise APIError(
                    status,
                    f"API error (status {status}): {resp.text}",
                    retryable=False,
                )

            try:
                return resp.json()
            except ValueError as exc:
                url_path = urllib.parse.urlsplit(resp.url or "").path
                raise HuntingError(
                    f"Failed to decode JSON response from {url_path or 'API'} "
                    f"(status {status}): {resp.text[:500]}"
                ) from exc
        finally:
            resp.close()

    def _request_with_retry(
        self,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        last_err: Exception | None = None
        current_interval = self.backoff_config.initial_interval

        for attempt in range(self.max_retries):
            if attempt > 0:
                wait_seconds = current_interval + (
                    random.random()
                    * self.backoff_config.randomization_factor
                    * current_interval
                )
                if isinstance(last_err, APIError) and last_err.retry_after is not None:
                    wait_seconds = max(wait_seconds, last_err.retry_after)

                logger.warning(
                    "Retry attempt %d/%d after %.1fs (%s)",
                    attempt + 1,
                    self.max_retries,
                    wait_seconds,
                    last_err,
                )
                time.sleep(wait_seconds)
                current_interval = min(
                    current_interval * self.backoff_config.multiplier,
                    self.backoff_config.max_interval,
                )

            try:
                return self._request_once(method, url, payload=payload, headers=headers)
            except APIError as exc:
                last_err = exc
                if exc.retryable and not exc.fatal:
                    continue
                raise

        raise HuntingError(
            f"Request failed after {self.max_retries} attempts: {last_err}"
        ) from last_err

    def _get_with_retry(
        self, url: str, headers: dict[str, str] | None = None
    ) -> Any:
        return self._request_with_retry("GET", url, payload=None, headers=headers)

    def _post_with_retry(
        self,
        url: str,
        payload: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> Any:
        return self._request_with_retry("POST", url, payload=payload, headers=headers)


# ============================================================================
# Helpers, KQL Builder, Timeline File Loading, Event Merging & Output Formatting
# ============================================================================


def _parse_iso_datetime(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    # Truncate >6 fractional second digits (e.g. .NET 7-digit ticks) for compatibility
    normalized = re.sub(r"\.(\d{6})\d+", r".\1", normalized)
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _ensure_utc_datetime(value: datetime | str) -> datetime:
    if isinstance(value, str):
        return _parse_iso_datetime(value)
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")


def _format_timestamp(value: datetime | str) -> str:
    dt = _ensure_utc_datetime(value)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _format_timestamp_7digits(value: datetime | str) -> str:
    dt = _ensure_utc_datetime(value)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"


def _escape_kql_string(value: str) -> str:
    """Escape a string literal for KQL double-quoted strings and reject control chars."""
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("Device name must not contain control characters or newlines.")
    return value.replace("\\", "\\\\").replace('"', '\\"')


def build_device_hunting_query(
    device_name: str,
    start_time: datetime | str,
    end_time: datetime | str,
) -> str:
    """Build the unified 11-table Defender Advanced Hunting KQL query.

    Defender XDR tables already expose a built-in ``Type`` column with the
    source table name, so plain ``union`` preserves it without colliding.
    """
    cleaned_device = device_name.strip()
    if not cleaned_device:
        raise ValueError("device_name must not be empty.")
    escaped_device = _escape_kql_string(cleaned_device)

    start_iso = _format_timestamp(start_time)
    end_iso = _format_timestamp(end_time)
    if _parse_iso_datetime(start_iso) >= _parse_iso_datetime(end_iso):
        raise ValueError("start_time must be earlier than end_time.")

    tables = ",\n    ".join(DEFENDER_HUNTING_TABLES)
    return (
        f"union\n"
        f"    {tables}\n"
        f'| where DeviceName contains "{escaped_device}"\n'
        f"| where Timestamp between (datetime({start_iso}) .. datetime({end_iso}))\n"
        f"| sort by Timestamp asc"
    )


def extract_devices_from_rows(rows: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Extract unique ``(DeviceId, DeviceName)`` pairs from Advanced Hunting rows."""
    seen: dict[str, str] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        device_id = str(row.get("DeviceId") or "").strip()
        if not device_id:
            continue
        device_name = str(row.get("DeviceName") or "").strip()
        if device_id not in seen or (not seen[device_id] and device_name):
            seen[device_id] = device_name
    return list(seen.items())


def _parse_from_date_from_url(url_or_path: str) -> datetime | None:
    parsed = urllib.parse.urlparse(url_or_path)
    qs = urllib.parse.parse_qs(parsed.query)
    vals = qs.get("fromDate")
    if not vals or not vals[0]:
        return None
    try:
        return _parse_iso_datetime(vals[0])
    except ValueError:
        return None


def extract_event_timestamp_str(event: dict[str, Any]) -> str | None:
    for key in ("Timestamp", "ActionTimeIsoString", "ActionTime", "EventTime", "CreationTime"):
        val = event.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def extract_event_timestamp(event: dict[str, Any]) -> datetime | None:
    ts_str = extract_event_timestamp_str(event)
    if not ts_str:
        return None
    try:
        return _parse_iso_datetime(ts_str)
    except ValueError:
        return None


def _is_gzip_file(path: str) -> bool:
    if path.lower().endswith(".gz"):
        return True
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"\x1f\x8b"
    except OSError:
        return False


def resolve_timeline_file_paths(specs: list[str]) -> list[str]:
    resolved: list[str] = []
    seen: set[str] = set()

    for raw_spec in specs:
        for part in raw_spec.split(","):
            spec = part.strip()
            if not spec:
                continue

            expanded: list[str] = []
            if os.path.isdir(spec):
                for entry in sorted(os.listdir(spec)):
                    lower = entry.lower()
                    if lower.endswith((".jsonl", ".jsonl.gz")):
                        expanded.append(os.path.join(spec, entry))
            elif any(ch in spec for ch in ("*", "?", "[")):
                expanded.extend(sorted(glob.glob(spec)))
            else:
                if not os.path.exists(spec):
                    raise ValueError(f"Timeline file not found: {spec}")
                expanded.append(spec)

            for path in expanded:
                abs_path = os.path.abspath(path)
                if os.path.isfile(abs_path) and abs_path not in seen:
                    seen.add(abs_path)
                    resolved.append(abs_path)

    return resolved


def load_timeline_files(
    paths: list[str],
    *,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for path in paths:
        opener = gzip.open if _is_gzip_file(path) else open
        count_in_file = 0
        with opener(path, "rt", encoding="utf-8") as fh:  # type: ignore[call-overload]
            for line_num, line in enumerate(fh, start=1):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    obj = json.loads(stripped)
                except ValueError as exc:
                    logger.warning(
                        "Skipping malformed JSON in %s:%d (%s)", path, line_num, exc
                    )
                    continue
                if not isinstance(obj, dict):
                    continue

                if start_time is not None or end_time is not None:
                    ev_ts = extract_event_timestamp(obj)
                    if ev_ts is not None:
                        if start_time is not None and ev_ts < start_time:
                            continue
                        if end_time is not None and ev_ts >= end_time:
                            continue

                events.append(obj)
                count_in_file += 1

        logger.debug("Loaded %d timeline event(s) from %s", count_in_file, path)
    return events


def load_entity_list(
    cli_values: list[str] | None, file_path: str | None, entity_label: str
) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []

    for raw in cli_values or []:
        for part in raw.split(","):
            val = part.strip()
            if val and val not in seen:
                seen.add(val)
                unique.append(val)

    if file_path:
        try:
            with open(file_path, encoding="utf-8") as fh:
                for line in fh:
                    val = line.strip()
                    if val and not val.startswith("#") and val not in seen:
                        seen.add(val)
                        unique.append(val)
        except OSError as exc:
            raise ValueError(
                f"Failed to read {entity_label} file '{file_path}': {exc}"
            ) from exc

    return unique


def _prepare_tagged_event(
    event: dict[str, Any],
    source: str,
    *,
    normalize: bool = True,
) -> dict[str, Any]:
    row = dict(event)
    row.setdefault("_source", source)

    if normalize:
        ts_str = extract_event_timestamp_str(row)
        if ts_str and "Timestamp" not in row:
            row["Timestamp"] = ts_str

        machine = row.get("Machine")
        if isinstance(machine, dict):
            mach_id = machine.get("MachineId") or machine.get("SenseMachineId")
            mach_name = machine.get("Name") or machine.get("ComputerDnsName")
            if mach_id and "DeviceId" not in row:
                row["DeviceId"] = mach_id
            if mach_name and "DeviceName" not in row:
                row["DeviceName"] = mach_name

    return row


def _dedup_keys_for_event(
    event: dict[str, Any], ev_ts: datetime | None
) -> list[tuple[str, ...]]:
    canonical_copy = {
        k: v for k, v in event.items() if k not in ("_source", "Id", "RowNumber")
    }
    digest = hashlib.sha256(
        json.dumps(canonical_copy, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    keys: list[tuple[str, ...]] = [("hash", digest)]

    # MDE behavioral / MITRE observations (IsCyberData=True / ActionType="OneCyber") only exist in
    # Timeline and can emit multiple distinct observations referencing the same raw ReportId.
    # Never collapse them against raw Advanced Hunting events or against each other by ReportId.
    if event.get("IsCyberData") is True or event.get("ActionType") == "OneCyber":
        return keys

    device_id = event.get("DeviceId")
    if not device_id and isinstance(event.get("Machine"), dict):
        machine = event["Machine"]
        device_id = machine.get("MachineId") or machine.get("SenseMachineId")

    rep = event.get("ReportId")
    day_bucket = ev_ts.strftime("%Y-%m-%d") if ev_ts is not None else ""

    if device_id and rep is not None and str(rep) not in ("", "0"):
        dev_norm = str(device_id).strip().lower()
        keys.append(("dev_report", dev_norm, str(rep), day_bucket))

    return keys


def combine_events(
    hunting_events: list[dict[str, Any]],
    timeline_batches: list[tuple[str, list[dict[str, Any]]]],
    *,
    dedup: bool = True,
    prefer_source: str = "hunting",
    normalize: bool = True,
    sort_order: str = "asc",
) -> tuple[list[dict[str, Any]], int]:
    """Combine Advanced Hunting rows with Timeline batches into a single event list."""
    tagged_hunting = [
        _prepare_tagged_event(ev, "hunting", normalize=normalize)
        for ev in hunting_events
    ]
    tagged_timeline: list[dict[str, Any]] = []
    for source_name, batch in timeline_batches:
        for ev in batch:
            tagged_timeline.append(
                _prepare_tagged_event(ev, source_name, normalize=normalize)
            )

    if prefer_source == "timeline":
        ordered_candidates = tagged_timeline + tagged_hunting
    else:
        ordered_candidates = tagged_hunting + tagged_timeline

    kept: list[tuple[datetime | None, int, dict[str, Any]]] = []
    seen_keys: set[tuple[str, ...]] = set()
    dedup_dropped = 0

    for idx, row in enumerate(ordered_candidates):
        ev_ts = extract_event_timestamp(row)
        if dedup:
            keys = _dedup_keys_for_event(row, ev_ts)
            if any(k in seen_keys for k in keys):
                dedup_dropped += 1
                continue
            seen_keys.update(keys)

        kept.append((ev_ts, idx, row))

    if sort_order in ("asc", "desc"):
        epoch_min = datetime.min.replace(tzinfo=UTC)
        reverse = sort_order == "desc"
        kept.sort(
            key=lambda item: (item[0] if item[0] is not None else epoch_min, item[1]),
            reverse=reverse,
        )

    return [item[2] for item in kept], dedup_dropped


def _build_columns_for_tabular(response: HuntingQueryResponse) -> list[str]:
    schema_cols = [col.name for col in response.schema if col.name]
    if not response.results:
        return schema_cols

    priority_cols = ["Timestamp", "_source", "DeviceName", "DeviceId", "ActionType", "ReportId"]
    seen: dict[str, None] = {}

    has_combined = any("_source" in r for r in response.results)
    if has_combined:
        for pcol in priority_cols:
            if any(pcol in r for r in response.results):
                seen.setdefault(pcol, None)

    for scol in schema_cols:
        seen.setdefault(scol, None)

    for row in response.results:
        for key in row:
            seen.setdefault(key, None)

    return list(seen.keys())


def write_output(
    response: HuntingQueryResponse,
    stream: TextIO,
    output_format: str,
    raw: bool = False,
) -> None:
    if raw:
        json.dump(response.raw, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
        return

    if output_format == "jsonl":
        for row in response.results:
            stream.write(json.dumps(row, ensure_ascii=False) + "\n")
        return

    if output_format == "json":
        json.dump(response.results, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
        return

    columns = _build_columns_for_tabular(response)

    if output_format == "csv":
        if not columns:
            return
        writer = csv.DictWriter(
            stream, fieldnames=columns, extrasaction="ignore", lineterminator="\n"
        )
        writer.writeheader()
        for row in response.results:
            flat_row = {
                k: (
                    json.dumps(v, ensure_ascii=False)
                    if isinstance(v, (dict, list))
                    else v
                )
                for k, v in row.items()
            }
            writer.writerow(flat_row)
        return

    if output_format == "table":
        if not response.results:
            stream.write("(0 rows)\n")
            return
        str_rows: list[list[str]] = []
        for row in response.results:
            str_rows.append(
                [
                    json.dumps(row.get(col), ensure_ascii=False)
                    if isinstance(row.get(col), (dict, list))
                    else ("" if row.get(col) is None else str(row.get(col)))
                    for col in columns
                ]
            )
        widths = [
            max(len(col), *(len(r[idx]) for r in str_rows))
            for idx, col in enumerate(columns)
        ]
        header_line = " | ".join(col.ljust(widths[i]) for i, col in enumerate(columns))
        sep_line = "-+-".join("-" * widths[i] for i in range(len(columns)))
        stream.write(header_line + "\n")
        stream.write(sep_line + "\n")
        for r in str_rows:
            stream.write(
                " | ".join(r[i].ljust(widths[i]) for i in range(len(columns))) + "\n"
            )
        return

    raise ValueError(f"Unsupported output format: {output_format}")


# ============================================================================
# CLI Entrypoint
# ============================================================================


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="defender_hunting.py",
        description=(
            "Execute KQL queries against Microsoft Defender XDR Advanced Hunting "
            "and optionally fetch/merge Device & Identity Timeline events."
        ),
    )

    auth_group = parser.add_argument_group("Authentication")
    auth_group.add_argument(
        "--tenant-id",
        default=os.environ.get("MDE_TENANT_ID", ""),
        help="Azure AD tenant ID (or MDE_TENANT_ID env var)",
    )
    auth_group.add_argument(
        "--client-id",
        default=os.environ.get("MDE_CLIENT_ID", DEFAULT_CLIENT_ID),
        help=f"OAuth client ID (default: Microsoft Teams {DEFAULT_CLIENT_ID}, or MDE_CLIENT_ID)",
    )
    auth_group.add_argument(
        "--refresh-token",
        default=os.environ.get("MDE_REFRESH_TOKEN", ""),
        help="OAuth 2.0 refresh token (or MDE_REFRESH_TOKEN env var)",
    )
    auth_group.add_argument(
        "--ests-cookie",
        default=os.environ.get("MDE_ESTS_COOKIE", ""),
        help="ESTSAUTHPERSISTENT browser cookie value (or MDE_ESTS_COOKIE env var)",
    )
    auth_group.add_argument(
        "--sccauth",
        default=os.environ.get("MDE_SCCAUTH", ""),
        help="Direct sccauth session cookie from security.microsoft.com (or MDE_SCCAUTH)",
    )
    auth_group.add_argument(
        "--xsrf-token",
        default=os.environ.get("MDE_XSRF_TOKEN", ""),
        help="Direct xsrf-token cookie from security.microsoft.com (or MDE_XSRF_TOKEN)",
    )

    query_group = parser.add_argument_group("Advanced Hunting Query")
    q_mutex = query_group.add_mutually_exclusive_group(required=False)
    q_mutex.add_argument(
        "-q",
        "--query",
        help="KQL query string to execute (e.g. 'DeviceInfo | take 10')",
    )
    q_mutex.add_argument(
        "-f",
        "--query-file",
        help="Path to a file containing the KQL query (use '-' for stdin)",
    )

    tl_group = parser.add_argument_group("Timeline Sources & Options")
    tl_group.add_argument(
        "-d",
        "--devices",
        action="append",
        help=(
            "Comma-separated device hostnames or 40-char machine IDs to fetch from "
            "Defender Device Timeline API (or MDE_DEVICES env var)"
        ),
    )
    tl_group.add_argument(
        "--device-file",
        help="File containing device hostnames/machine IDs (one per line)",
    )
    tl_group.add_argument(
        "--identities",
        action="append",
        help="Comma-separated identity usernames/UPNs to fetch from Defender Identity Timeline API",
    )
    tl_group.add_argument(
        "--identity-file",
        help="File containing identity search terms (one per line)",
    )
    tl_group.add_argument(
        "-t",
        "--timeline-files",
        action="append",
        help=(
            "Local *_timeline.jsonl(.gz) file(s), glob pattern(s), or directory "
            "to load and merge"
        ),
    )
    tl_group.add_argument(
        "--keep-all-file-events",
        action="store_true",
        help="Do not filter local --timeline-files events by --from/--to/--days",
    )
    tl_group.add_argument(
        "-w",
        "--workers",
        type=int,
        default=5,
        help="Parallel workers for fetching multiple device/identity timelines (default: 5)",
    )
    tl_group.add_argument(
        "--timeline-days",
        type=int,
        default=7,
        help=(
            "Default lookback in days for live Timeline API calls when --from/--days/"
            "--hours/--minutes is not set (default: 7)"
        ),
    )
    tl_group.add_argument(
        "--page-size",
        type=int,
        default=1000,
        help="Events per Timeline API page, 1-1000 (default: 1000)",
    )
    tl_group.add_argument(
        "--timeline-search",
        default="",
        help="Optional search filter applied to initial device timeline API request",
    )
    tl_group.add_argument(
        "--generate-identity-events",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include generateIdentityEvents in device timeline API requests (default: true)",
    )
    tl_group.add_argument(
        "--include-identity-events",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include includeIdentityEvents in device timeline API requests (default: true)",
    )
    tl_group.add_argument(
        "--support-mdi-only-events",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include supportMdiOnlyEvents in device timeline API requests (default: true)",
    )
    tl_group.add_argument(
        "--include-sentinel-events",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include includeSentinelEvents in device timeline API requests (default: true)",
    )

    merge_group = parser.add_argument_group("Merge & Deduplication")
    merge_group.add_argument(
        "--no-dedup",
        action="store_true",
        help="Keep duplicate events that appear in both Advanced Hunting and Timeline",
    )
    merge_group.add_argument(
        "--prefer-source",
        choices=["hunting", "timeline"],
        default="hunting",
        help=(
            "Which event record to keep when deduplicating matching (DeviceId, ReportId) "
            "events across sources (default: hunting)"
        ),
    )
    merge_group.add_argument(
        "--no-normalize",
        action="store_true",
        help="Do not add top-level Timestamp/DeviceId/DeviceName aliases onto Timeline events",
    )
    merge_group.add_argument(
        "--sort",
        choices=["asc", "desc", "none"],
        default="asc",
        help="Timestamp sort order when merging timeline events (default: asc)",
    )

    opts_group = parser.add_argument_group("Query & Time Parameters")
    opts_group.add_argument(
        "--from",
        dest="from_date",
        help="Optional StartTime in ISO-8601/RFC3339 format (e.g. 2026-11-25T00:00:00Z)",
    )
    opts_group.add_argument(
        "--to",
        dest="to_date",
        help="Optional EndTime in ISO-8601/RFC3339 format (defaults to now UTC if --from is set)",
    )
    lookback_mutex = opts_group.add_mutually_exclusive_group()
    lookback_mutex.add_argument("--days", type=int)
    lookback_mutex.add_argument("--hours", type=int)
    lookback_mutex.add_argument("--minutes", type=int)
    opts_group.add_argument("--max-records", type=int)
    opts_group.add_argument(
        "--query-origin",
        default=os.environ.get("MDE_QUERY_ORIGIN", DEFAULT_QUERY_ORIGIN),
    )
    opts_group.add_argument("--use-fanout", action="store_true", default=False)
    opts_group.add_argument("--endpoint", default=None)

    out_group = parser.add_argument_group("Output")
    out_group.add_argument("-o", "--output")
    out_group.add_argument("-z", "--gzip", action="store_true")
    out_group.add_argument(
        "--format",
        choices=["jsonl", "json", "csv", "table"],
        default="jsonl",
    )
    out_group.add_argument("--raw", action="store_true")

    net_group = parser.add_argument_group("HTTP & Retries")
    net_group.add_argument("--timeout", type=float, default=300.0)
    net_group.add_argument("--max-retries", type=int, default=5)
    net_group.add_argument("--backoff-initial", type=float, default=5.0)
    net_group.add_argument("--backoff-max", type=float, default=60.0)
    net_group.add_argument("-v", "--verbose", action="store_true")

    return parser


def resolve_authenticator(args: argparse.Namespace) -> Authenticator:
    has_refresh = bool(args.refresh_token)
    has_ests = bool(args.ests_cookie)
    has_direct_cookies = bool(args.sccauth or args.xsrf_token)

    chosen_count = sum([has_refresh, has_ests, has_direct_cookies])
    if chosen_count == 0:
        raise ValueError(
            "Authentication required: provide --refresh-token (MDE_REFRESH_TOKEN), "
            "--ests-cookie (MDE_ESTS_COOKIE), or --sccauth + --xsrf-token"
        )
    if chosen_count > 1:
        raise ValueError(
            "Multiple authentication methods provided; please specify only one of "
            "--refresh-token, --ests-cookie, or (--sccauth + --xsrf-token)"
        )

    if has_refresh:
        if not args.tenant_id:
            raise ValueError("--tenant-id (or MDE_TENANT_ID) is required with --refresh-token")
        return RefreshTokenAuthenticator(
            tenant_id=args.tenant_id,
            refresh_token=args.refresh_token,
            client_id=args.client_id or DEFAULT_CLIENT_ID,
            timeout=min(args.timeout, 60.0),
        )

    if has_ests:
        return ESTSAuthenticator(
            ests_cookie=args.ests_cookie,
            tenant_id=args.tenant_id,
            timeout=min(args.timeout, 60.0),
        )

    if not (args.sccauth and args.xsrf_token):
        raise ValueError("Both --sccauth and --xsrf-token must be provided together")
    return SessionCookieAuthenticator(sccauth=args.sccauth, xsrf_token=args.xsrf_token)


def resolve_time_range(
    args: argparse.Namespace,
) -> tuple[datetime | None, datetime | None]:
    if args.from_date and (args.days or args.hours or args.minutes):
        raise ValueError("Cannot combine --from/--to with --days/--hours/--minutes")

    if args.from_date or args.to_date:
        if not args.from_date:
            raise ValueError("--from is required when --to is specified")
        start_dt = _parse_iso_datetime(args.from_date)
        end_dt = _parse_iso_datetime(args.to_date) if args.to_date else datetime.now(UTC)
        if start_dt >= end_dt:
            raise ValueError("--from date must be earlier than --to date")
        return start_dt, end_dt

    now = datetime.now(UTC)
    if args.days is not None:
        if args.days <= 0:
            raise ValueError("--days must be positive")
        return now - timedelta(days=args.days), now
    if args.hours is not None:
        if args.hours <= 0:
            raise ValueError("--hours must be positive")
        return now - timedelta(hours=args.hours), now
    if args.minutes is not None:
        if args.minutes <= 0:
            raise ValueError("--minutes must be positive")
        return now - timedelta(minutes=args.minutes), now

    return None, None


def load_query_text(args: argparse.Namespace) -> str | None:
    if args.query is not None:
        text = args.query.strip()
        if not text:
            raise ValueError("Query string (-q/--query) must not be empty")
        return text
    if args.query_file is not None:
        if args.query_file == "-":
            text = sys.stdin.read().strip()
        else:
            with open(args.query_file, encoding="utf-8") as fh:
                text = fh.read().strip()
        if not text:
            raise ValueError("Query file is empty")
        return text
    return None


def _fetch_live_timelines(
    client: AdvancedHuntingClient,
    devices: list[str],
    identities: list[str],
    from_dt: datetime,
    to_dt: datetime,
    device_opts: DeviceTimelineOptions,
    workers: int,
) -> list[tuple[str, list[dict[str, Any]]]]:
    batches: list[tuple[str, list[dict[str, Any]]]] = []
    max_workers = max(1, workers)

    if devices:
        resolved_devices: list[ResolvedDevice] = []
        seen_machine_ids: set[str] = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            future_map = {pool.submit(client.resolve_device, d): d for d in devices}
            for fut in concurrent.futures.as_completed(future_map):
                dev = fut.result()
                if dev.machine_id in seen_machine_ids:
                    continue
                seen_machine_ids.add(dev.machine_id)
                resolved_devices.append(dev)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            dev_futures = [
                pool.submit(client.download_device_timeline, dev, from_dt, to_dt, device_opts)
                for dev in resolved_devices
            ]
            for fut in concurrent.futures.as_completed(dev_futures):
                batches.append(("device_timeline", fut.result()))

    if identities:
        resolved_identities: list[ResolvedIdentity] = []
        seen_radius_ids: set[str] = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            id_resolve_futs = {
                pool.submit(client.resolve_identity_by_search, ident): ident
                for ident in identities
            }
            for fut in concurrent.futures.as_completed(id_resolve_futs):
                ident_obj = fut.result()
                if ident_obj.radius_user_id in seen_radius_ids:
                    continue
                seen_radius_ids.add(ident_obj.radius_user_id)
                resolved_identities.append(ident_obj)

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            id_dl_futs = [
                pool.submit(
                    client.download_identity_timeline,
                    ident_obj,
                    from_dt,
                    to_dt,
                    device_opts.page_size,
                )
                for ident_obj in resolved_identities
            ]
            for fut in concurrent.futures.as_completed(id_dl_futs):
                batches.append(("identity_timeline", fut.result()))

    return batches


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(message)s",
        stream=sys.stderr,
    )

    try:
        query_text = load_query_text(args)

        raw_devices = args.devices
        if not raw_devices and not args.device_file and os.environ.get("MDE_DEVICES"):
            raw_devices = [os.environ["MDE_DEVICES"]]

        devices = load_entity_list(raw_devices, args.device_file, "device")
        identities = load_entity_list(args.identities, args.identity_file, "identity")
        timeline_file_paths = (
            resolve_timeline_file_paths(args.timeline_files) if args.timeline_files else []
        )

        has_live_timeline = bool(devices or identities)
        has_timeline_inputs = bool(has_live_timeline or timeline_file_paths)

        if not query_text and not has_timeline_inputs:
            raise ValueError(
                "Nothing to execute: specify a KQL query (-q/-f) and/or timeline sources "
                "(--devices, --device-file, --identities, --identity-file, --timeline-files)"
            )

        if args.workers < 1:
            raise ValueError("--workers must be at least 1")
        if args.timeline_days <= 0:
            raise ValueError("--timeline-days must be positive")

        start_dt, end_dt = resolve_time_range(args)
        needs_api_client = bool(query_text or has_live_timeline)

        hunting_response: HuntingQueryResponse | None = None
        timeline_batches: list[tuple[str, list[dict[str, Any]]]] = []

        if needs_api_client:
            authenticator = resolve_authenticator(args)
            backoff_cfg = BackoffConfig(
                initial_interval=args.backoff_initial,
                max_interval=args.backoff_max,
            )

            with AdvancedHuntingClient(
                authenticator=authenticator,
                tenant_id=args.tenant_id,
                timeout=args.timeout,
                max_retries=args.max_retries,
                backoff_config=backoff_cfg,
                max_pool_size=max(20, args.workers * 2),
            ) as client:
                if query_text:
                    hunting_response = client.run_query(
                        query_text,
                        query_origin=args.query_origin,
                        start_time=start_dt,
                        end_time=end_dt,
                        max_record_count=args.max_records,
                        use_fanout=args.use_fanout,
                        endpoint_url=args.endpoint,
                    )

                if has_live_timeline:
                    now_utc = datetime.now(UTC)
                    tl_end = end_dt if end_dt is not None else now_utc
                    tl_start = (
                        start_dt
                        if start_dt is not None
                        else tl_end - timedelta(days=args.timeline_days)
                    )
                    device_opts = DeviceTimelineOptions(
                        generate_identity_events=args.generate_identity_events,
                        include_identity_events=args.include_identity_events,
                        support_mdi_only_events=args.support_mdi_only_events,
                        include_sentinel_events=args.include_sentinel_events,
                        page_size=args.page_size,
                        search=args.timeline_search,
                    )
                    timeline_batches.extend(
                        _fetch_live_timelines(
                            client=client,
                            devices=devices,
                            identities=identities,
                            from_dt=tl_start,
                            to_dt=tl_end,
                            device_opts=device_opts,
                            workers=args.workers,
                        )
                    )

        if timeline_file_paths:
            file_start = None if args.keep_all_file_events else start_dt
            file_end = None if args.keep_all_file_events else end_dt
            file_events = load_timeline_files(
                timeline_file_paths,
                start_time=file_start,
                end_time=file_end,
            )
            timeline_batches.append(("timeline_file", file_events))

        if has_timeline_inputs:
            hunting_rows = hunting_response.results if hunting_response else []
            hunting_schema = hunting_response.schema if hunting_response else []
            combined_rows, dedup_count = combine_events(
                hunting_events=hunting_rows,
                timeline_batches=timeline_batches,
                dedup=not args.no_dedup,
                prefer_source=args.prefer_source,
                normalize=not args.no_normalize,
                sort_order=args.sort,
            )
            raw_envelope: dict[str, Any] = {
                "Results": combined_rows,
                "Schema": [{"Name": c.name, "Type": c.data_type} for c in hunting_schema],
                "Stats": {
                    "HuntingCount": len(hunting_rows),
                    "TimelineCount": sum(len(b) for _, b in timeline_batches),
                    "DeduplicatedCount": dedup_count,
                    "FinalCount": len(combined_rows),
                },
            }
            response = HuntingQueryResponse(
                results=combined_rows,
                schema=hunting_schema,
                raw=raw_envelope,
            )
        else:
            assert hunting_response is not None
            response = hunting_response

        if args.output:
            out_path = args.output
            if args.gzip and not out_path.endswith(".gz"):
                out_path = f"{out_path}.gz"
            parent = os.path.dirname(os.path.abspath(out_path))
            if parent:
                os.makedirs(parent, exist_ok=True)

            if args.gzip or out_path.endswith(".gz"):
                with gzip.open(out_path, "wt", encoding="utf-8", newline="\n") as gz_out:
                    write_output(response, gz_out, args.format, raw=args.raw)
            else:
                with open(out_path, "w", encoding="utf-8", newline="\n") as file_out:
                    write_output(response, file_out, args.format, raw=args.raw)
        else:
            if args.gzip:
                buf = io.StringIO()
                write_output(response, buf, args.format, raw=args.raw)
                sys.stdout.buffer.write(gzip.compress(buf.getvalue().encode("utf-8")))
            else:
                if hasattr(sys.stdout, "reconfigure"):
                    sys.stdout.reconfigure(encoding="utf-8")
                write_output(response, sys.stdout, args.format, raw=args.raw)

        return 0

    except (ValueError, HuntingError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())

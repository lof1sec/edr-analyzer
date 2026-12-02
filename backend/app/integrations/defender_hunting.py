"""Microsoft Defender XDR Advanced Hunting client (portal apiproxy).

Executes KQL queries against Microsoft Defender XDR's internal portal proxy:
  https://security.microsoft.com/apiproxy/hunting/huntingQueryExecutorService/queryExecutor/v1/external?useFanOut=false

Supported authentication methods:
  1. OAuth 2.0 Refresh Token (``RefreshTokenAuthenticator``)
  2. ESTS Persistent Cookie (``ESTSAuthenticator``)
  3. Direct Portal Session Cookies (``SessionCookieAuthenticator``)
"""

from __future__ import annotations

import abc
import html
import json
import logging
import random
import re
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import requests
from requests.adapters import HTTPAdapter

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
# Authenticators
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

    Performs the OIDC form_post exchange (including MCAS intermediate redirect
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
        session.cookies.set("sccauth", self._sccauth_value, domain="security.microsoft.com", path="/")
        session.cookies.set("xsrf-token", self._xsrf_cookie_val, domain="security.microsoft.com", path="/")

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
            "provide an ESTS cookie or OAuth refresh token for automatic refresh"
        )


# ============================================================================
# Backoff & Advanced Hunting Client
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
    """HTTP client for Microsoft Defender XDR apiproxy Advanced Hunting."""

    def __init__(
        self,
        authenticator: Authenticator,
        tenant_id: str = "",
        base_url: str = BASE_URL,
        timeout: float = 300.0,
        max_retries: int = 5,
        backoff_config: BackoffConfig | None = None,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        self.auth = authenticator
        self.tenant_id = tenant_id
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max(1, max_retries)
        self.backoff_config = backoff_config or BackoffConfig()
        self.user_agent = user_agent

        self._session = requests.Session()
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=20)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> AdvancedHuntingClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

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
        """Execute a KQL query against the Defender XDR apiproxy endpoint."""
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

    def _post_once(
        self, url: str, payload: dict[str, Any], headers: dict[str, str]
    ) -> Any:
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")

        def build_prepared() -> requests.PreparedRequest:
            req_headers = {
                "User-Agent": self.user_agent,
                "Accept": "application/json",
                "Content-Type": "application/json",
                **headers,
            }
            req = requests.Request(
                method="POST",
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

        logger.debug("POST %s (payload=%d bytes)", url, len(body_bytes))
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

            if status >= 400:
                raise APIError(
                    status,
                    f"API error (status {status}): {resp.text}",
                    retryable=False,
                )

            try:
                return resp.json()
            except ValueError as exc:
                raise HuntingError(
                    f"Failed to decode JSON response (status {status}): {resp.text[:500]}"
                ) from exc
        finally:
            resp.close()

    def _post_with_retry(
        self, url: str, payload: dict[str, Any], headers: dict[str, str]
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
                return self._post_once(url, payload, headers)
            except APIError as exc:
                last_err = exc
                if exc.retryable and not exc.fatal:
                    continue
                raise

        raise HuntingError(
            f"Request failed after {self.max_retries} attempts: {last_err}"
        ) from last_err


# ============================================================================
# Helpers & KQL Query Builder
# ============================================================================


def _parse_iso_datetime(value: str) -> datetime:
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _format_timestamp(value: datetime | str) -> str:
    if isinstance(value, str):
        dt = _parse_iso_datetime(value)
    elif isinstance(value, datetime):
        dt = (
            value.replace(tzinfo=UTC)
            if value.tzinfo is None
            else value.astimezone(UTC)
        )
    else:
        raise TypeError(f"Unsupported timestamp type: {type(value).__name__}")
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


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

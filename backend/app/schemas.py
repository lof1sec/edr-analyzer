from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class DatasetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    created_at: datetime
    log_count: int

class GraphNode(BaseModel):
    data: dict[str, Any]

class GraphEdge(BaseModel):
    data: dict[str, Any]

class GraphResponse(BaseModel):
    elements: dict[str, list[Any]] # contains nodes and edges


class Position(BaseModel):
    """A saved node position (Cytoscape coordinates)."""

    x: float
    y: float


class LayoutRequest(BaseModel):
    """Persisted graph layout: node id -> position."""

    positions: dict[str, Position] = Field(default_factory=dict)


class ViewStateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rangeFrom: int | None = None
    rangeTo: int | None = None
    globalSearch: str = Field(default="", max_length=4096)
    hiddenEventTypes: list[str] = Field(default_factory=list, max_length=10000)
    hiddenUsers: list[str] = Field(default_factory=list, max_length=10000)
    hiddenPids: list[str] = Field(default_factory=list, max_length=10000)
    hiddenElements: list[str] = Field(default_factory=list, max_length=100000)

    @field_validator("hiddenEventTypes", "hiddenUsers", "hiddenPids", "hiddenElements")
    @classmethod
    def validate_ids(cls, values: list[str]) -> list[str]:
        if any(not value or len(value) > 8192 for value in values):
            raise ValueError("Filter values must be nonempty and at most 8192 characters")
        return list(dict.fromkeys(values))

    @model_validator(mode="after")
    def validate_range(self):
        if self.rangeFrom is not None and self.rangeTo is not None and self.rangeFrom > self.rangeTo:
            raise ValueError("rangeFrom must not exceed rangeTo")
        return self


class SubgraphRequest(BaseModel):
    """Parameters for string- or regex-driven subgraph extraction."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    terms: list[str] = Field(min_length=1, max_length=50)
    match_mode: Literal["any", "all"] = "any"
    regex: bool = False
    include_ancestry: bool = True
    include_descendants: bool = True
    hops: int = Field(default=1, ge=0, le=3)
    from_ms: int | None = Field(default=None, alias="from")
    to_ms: int | None = Field(default=None, alias="to")

    @field_validator("terms")
    @classmethod
    def validate_terms(cls, values: list[str]) -> list[str]:
        cleaned = [value.strip() for value in values if value and value.strip()]
        if not cleaned:
            raise ValueError("Provide at least one non-empty search term.")
        if any(len(value) > 4096 for value in cleaned):
            raise ValueError("Each search term must be at most 4096 characters.")
        return cleaned

    @model_validator(mode="after")
    def validate_time_window(self):
        if self.from_ms is not None and self.to_ms is not None and self.from_ms > self.to_ms:
            raise ValueError("'from' must not exceed 'to'.")
        return self


class DefenderImportRequest(BaseModel):
    """Parameters to fetch Defender XDR Advanced Hunting events into a dataset."""

    model_config = ConfigDict(extra="forbid")

    device_name: str = Field(min_length=1, max_length=256)
    start_time: datetime
    end_time: datetime
    tenant_id: str = Field(default="", max_length=128)
    auth_method: Literal["refresh_token", "ests_cookie"]
    refresh_token: str | None = Field(default=None, max_length=16384)
    client_id: str | None = Field(default=None, max_length=128)
    ests_cookie: str | None = Field(default=None, max_length=16384)
    dataset_name: str | None = Field(default=None, max_length=256)
    max_records: int | None = Field(default=None, ge=1, le=500000)
    include_timeline: bool = False
    timeline_search: str | None = Field(default=None, max_length=256)

    @field_validator("timeline_search")
    @classmethod
    def validate_timeline_search(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if any(ord(ch) < 32 for ch in stripped):
            raise ValueError("timeline_search must not contain control characters.")
        return stripped or None

    @field_validator("device_name")
    @classmethod
    def validate_device_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("device_name must not be empty.")
        if any(ord(ch) < 32 for ch in stripped):
            raise ValueError("device_name must not contain control characters.")
        return stripped

    @field_validator("tenant_id")
    @classmethod
    def strip_tenant_id(cls, value: str) -> str:
        return value.strip()

    @model_validator(mode="after")
    def validate_import_params(self):
        start_utc = (
            self.start_time.replace(tzinfo=UTC)
            if self.start_time.tzinfo is None
            else self.start_time.astimezone(UTC)
        )
        end_utc = (
            self.end_time.replace(tzinfo=UTC)
            if self.end_time.tzinfo is None
            else self.end_time.astimezone(UTC)
        )
        if start_utc >= end_utc:
            raise ValueError("start_time must be earlier than end_time.")
        self.start_time = start_utc
        self.end_time = end_utc

        if self.auth_method == "refresh_token":
            if not self.tenant_id:
                raise ValueError("tenant_id is required for OAuth refresh token authentication.")
            if not (self.refresh_token and self.refresh_token.strip()):
                raise ValueError("refresh_token is required for OAuth refresh token authentication.")
        elif self.auth_method == "ests_cookie":
            if not (self.ests_cookie and self.ests_cookie.strip()):
                raise ValueError("ests_cookie is required for ESTS cookie authentication.")
        return self


FalconCloudRegion = Literal["us1", "us2", "eu1", "usgov1", "usgov2"]


class FalconProfileCreate(BaseModel):
    """Create or update a saved CrowdStrike Falcon client profile (no secrets)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    client_id: str = Field(min_length=1, max_length=128)
    cloud_region: FalconCloudRegion = "us2"
    repository: str = Field(default="search-all", min_length=1, max_length=128)

    @field_validator("name", "client_id", "repository")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty.")
        if any(ord(ch) < 32 for ch in stripped):
            raise ValueError("Field must not contain control characters.")
        return stripped


class FalconProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    client_id: str
    cloud_region: str
    repository: str
    created_at: datetime


class FalconImportRequest(BaseModel):
    """Parameters to fetch CrowdStrike Falcon NGSIEM events into a dataset."""

    model_config = ConfigDict(extra="forbid")

    device_name: str = Field(min_length=1, max_length=256)
    start_time: datetime
    end_time: datetime
    profile_id: int | None = None
    client_id: str | None = Field(default=None, max_length=128)
    client_secret: str = Field(min_length=1, max_length=4096)
    cloud_region: FalconCloudRegion | None = None
    repository: str | None = Field(default=None, max_length=128)
    limit: int | None = Field(default=10000, ge=0, le=200000)
    dataset_name: str | None = Field(default=None, max_length=256)
    save_profile: bool = False
    profile_name: str | None = Field(default=None, max_length=128)

    @field_validator("device_name")
    @classmethod
    def validate_device_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("device_name must not be empty.")
        if any(ord(ch) < 32 for ch in stripped):
            raise ValueError("device_name must not contain control characters.")
        return stripped

    @field_validator("client_secret")
    @classmethod
    def validate_client_secret(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("client_secret is required.")
        return stripped

    @field_validator("client_id", "repository", "profile_name", "dataset_name")
    @classmethod
    def strip_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if any(ord(ch) < 32 for ch in stripped):
            raise ValueError("Field must not contain control characters.")
        return stripped or None

    @model_validator(mode="after")
    def validate_falcon_params(self):
        start_utc = (
            self.start_time.replace(tzinfo=UTC)
            if self.start_time.tzinfo is None
            else self.start_time.astimezone(UTC)
        )
        end_utc = (
            self.end_time.replace(tzinfo=UTC)
            if self.end_time.tzinfo is None
            else self.end_time.astimezone(UTC)
        )
        if start_utc >= end_utc:
            raise ValueError("start_time must be earlier than end_time.")
        self.start_time = start_utc
        self.end_time = end_utc

        if self.profile_id is None and not self.client_id:
            raise ValueError("Provide either a saved profile or a client_id.")
        if self.save_profile and not self.profile_name:
            raise ValueError("profile_name is required when save_profile is enabled.")
        return self


class AuthStatus(BaseModel):
    """Tells the SPA whether to show first-run setup and if a session is active."""

    needs_setup: bool
    authenticated: bool
    username: str | None = None


class SetupRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("username")
    @classmethod
    def _strip_username(cls, value: str) -> str:
        stripped = value.strip()
        if len(stripped) < 3:
            raise ValueError("username must be at least 3 characters")
        return stripped


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=12, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    created_at: datetime

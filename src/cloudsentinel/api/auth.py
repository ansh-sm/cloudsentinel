"""API-key authentication (with OIDC-ready Bearer header extension point)."""

import hmac
import os
from collections.abc import Callable
from typing import Annotated

from fastapi import HTTPException, Security, status
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)
_BEARER_HEADER = HTTPBearer(auto_error=False)


def build_auth_dependency(
    *,
    configured_api_key: str | None,
    allow_insecure_no_auth: bool = False,
) -> Callable[..., str]:
    """Build a fail-closed constant-time API-key verification dependency."""

    def _verify(
        header_key: Annotated[str | None, Security(_API_KEY_HEADER)] = None,
        bearer: Annotated[HTTPAuthorizationCredentials | None, Security(_BEARER_HEADER)] = None,
    ) -> str:
        expected = (configured_api_key or os.environ.get("CLOUDSENTINEL_API_KEY", "")).strip()
        if not expected:
            if allow_insecure_no_auth:
                return "anonymous-local"
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="API authentication key is not configured.",
            )

        presented = header_key or (bearer.credentials if bearer is not None else None)
        if not presented:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing credentials (provide X-API-Key or Authorization: Bearer).",
                headers={"WWW-Authenticate": "Bearer"},
            )

        if not hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8")):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return "api-key-client"

    return _verify

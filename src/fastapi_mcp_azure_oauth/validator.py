"""Azure AD JWT token validation for FastAPI."""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

import jwt
from fastapi import Header, HTTPException
from jwt import PyJWKClient
from starlette.concurrency import run_in_threadpool

logger = logging.getLogger(__name__)

# Azure AD tenant IDs are GUIDs.  Anything else extracted from an unverified
# token is rejected before it can trigger a JWKS fetch or touch the cache.
_TENANT_ID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE
)


class TokenValidator:
    """Validates Azure AD JWT tokens for a FastAPI application.

    Supports both single-tenant and multi-tenant (``/organizations``) deployments.
    JWKS clients are cached per-tenant with a bounded eviction policy to prevent
    unbounded memory growth in unrestricted multi-tenant deployments.

    Only access tokens are accepted.  By default a token must be a delegated
    (user) token carrying a non-empty ``scp`` claim; ID tokens and app-only
    tokens are rejected.  App-only tokens are accepted only when
    ``required_roles`` is configured and the token carries one of those roles.

    Example::

        validator = TokenValidator(
            app_id="your-app-id",
            allowed_tenant_ids=["your-tenant-id"],
            required_scopes=["access_as_user"],
        )

        @app.post("/protected")
        async def handler(claims: dict = Depends(validator.as_dependency)):
            user_id = validator.get_user_id(claims)
            ...
    """

    # Maximum number of per-tenant JWKS clients to hold in memory.
    _JWKS_CACHE_MAX = 50

    def __init__(
        self,
        app_id: str,
        allowed_tenant_ids: Optional[List[str]] = None,
        *,
        required_scopes: Optional[List[str]] = None,
        required_roles: Optional[List[str]] = None,
        app_id_uri: Optional[str] = None,
        resource_metadata_url: Optional[str] = None,
    ) -> None:
        """
        Args:
            app_id:             Azure AD Application (client) ID.
            allowed_tenant_ids: Optional allowlist of tenant IDs. Tokens from
                                other tenants are rejected with HTTP 403.
                                ``None`` (default) accepts all Azure AD tenants.
            required_scopes:    Delegated scopes, of which the token's ``scp``
                                claim must contain at least one (e.g.
                                ``["access_as_user"]``).  ``None`` (default)
                                accepts any delegated token with a non-empty
                                ``scp`` claim.
            required_roles:     App roles that permit app-only (client
                                credentials) tokens.  The token's ``roles``
                                claim must contain at least one.  ``None``
                                (default) rejects all app-only tokens.
            app_id_uri:         An additional Application ID URI accepted as
                                the token audience, e.g. the public MCP URL
                                when it is registered as the app's
                                Application ID URI.  ``{app_id}`` and
                                ``api://{app_id}`` are always accepted.
            resource_metadata_url: URL of this server's RFC 9728 protected
                                resource metadata.  When set, it is included
                                as ``resource_metadata`` in every
                                ``WWW-Authenticate`` challenge, as the MCP
                                authorization spec requires.
        """
        self.app_id = app_id
        self.allowed_tenants: List[str] = [t.lower() for t in allowed_tenant_ids or []]
        self.required_scopes: List[str] = required_scopes or []
        self.required_roles: List[str] = required_roles or []
        self.accepted_audiences: List[str] = [app_id, f"api://{app_id}"]
        if app_id_uri:
            self.accepted_audiences.append(app_id_uri.rstrip("/"))
        self.resource_metadata_url = resource_metadata_url
        self.jwks_clients: Dict[str, PyJWKClient] = {}
        logger.info("TokenValidator initialised for app: %s", app_id)
        if self.allowed_tenants:
            logger.info("Tenant allowlist: %s", self.allowed_tenants)

    # ------------------------------------------------------------------
    # WWW-Authenticate challenges
    # ------------------------------------------------------------------

    def challenge_headers(
        self,
        error: Optional[str] = None,
        description: Optional[str] = None,
    ) -> Dict[str, str]:
        """Return a ``WWW-Authenticate`` header for a 401/403 response.

        Includes ``resource_metadata`` when ``resource_metadata_url`` is
        configured, so MCP clients can discover how to authenticate.  Use
        this in your own middleware to keep challenges consistent.
        """
        params = []
        if self.resource_metadata_url:
            params.append(f'resource_metadata="{self.resource_metadata_url}"')
        if error:
            params.append(f'error="{error}"')
        if description:
            params.append(f'error_description="{description}"')
        value = "Bearer " + ", ".join(params) if params else "Bearer"
        return {"WWW-Authenticate": value}

    # ------------------------------------------------------------------
    # JWKS client cache
    # ------------------------------------------------------------------

    def _get_jwks_client(self, tenant_id: str) -> PyJWKClient:
        """Return a cached JWKS client for *tenant_id*, evicting the oldest
        entry when the cache is at capacity."""
        if tenant_id not in self.jwks_clients:
            if len(self.jwks_clients) >= self._JWKS_CACHE_MAX:
                oldest = next(iter(self.jwks_clients))
                del self.jwks_clients[oldest]
                logger.debug("JWKS cache full — evicted tenant %s", oldest)
            jwks_uri = f"https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys"
            self.jwks_clients[tenant_id] = PyJWKClient(jwks_uri, cache_keys=True)
        return self.jwks_clients[tenant_id]

    # ------------------------------------------------------------------
    # Token validation
    # ------------------------------------------------------------------

    def validate_token(self, token: str) -> Dict[str, Any]:
        """Validate an Azure AD Bearer token and return verified claims.

        Steps performed:
        1. Decode without verification to extract ``iss`` / tenant ID.
        2. Check the tenant against the optional allowlist.
        3. Fetch the correct signing key from Microsoft's JWKS endpoint.
        4. Verify signature and expiry with ``RS256`` (``exp`` is required).
        5. Explicitly confirm the signed ``iss`` matches the tenant used to
           select the JWKS key (prevents key-confusion attacks).
        6. Verify ``aud`` is ``{app_id}``, ``api://{app_id}`` or the
           configured ``app_id_uri``.
        7. Verify the token is an access token with sufficient permissions
           (``scp`` for delegated tokens, ``roles`` for app-only tokens).

        This method performs blocking network I/O on a JWKS cache miss.  From
        async code use :meth:`validate_token_async` instead.

        Args:
            token: Raw JWT string (without ``Bearer `` prefix).

        Returns:
            Verified claims dict.

        Raises:
            :class:`fastapi.HTTPException` (401/403) on any failure.
        """
        unverified_claims: Dict[str, Any] = {}
        try:
            unverified_claims = jwt.decode(token, options={"verify_signature": False})

            # Step 1 — extract tenant from issuer
            issuer = unverified_claims.get("iss", "")
            if issuer.startswith("https://login.microsoftonline.com/"):
                tenant_id = issuer.split("/")[-2]
            elif issuer.startswith("https://sts.windows.net/"):
                tenant_id = issuer.split("/")[-2]
            else:
                raise HTTPException(
                    status_code=401,
                    detail="Token issuer is not Azure AD",
                    headers=self.challenge_headers("invalid_token", "Invalid issuer"),
                )

            if not _TENANT_ID_RE.match(tenant_id):
                raise HTTPException(
                    status_code=401,
                    detail="Token issuer is not Azure AD",
                    headers=self.challenge_headers("invalid_token", "Invalid issuer"),
                )
            tenant_id = tenant_id.lower()

            # Step 2 — tenant allowlist check
            if self.allowed_tenants and tenant_id not in self.allowed_tenants:
                raise HTTPException(
                    status_code=403,
                    detail=f"Tenant {tenant_id} is not authorized",
                )

            # Step 3 — fetch signing key
            jwks_client = self._get_jwks_client(tenant_id)
            signing_key = jwks_client.get_signing_key_from_jwt(token)

            # Step 4 — verify signature and expiry
            # verify_iss is intentionally omitted: PyJWT silently skips issuer
            # comparison unless an issuer= kwarg is supplied, making it a no-op.
            # We perform an explicit check in step 5 instead.
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                options={
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_aud": False,
                    "require": ["exp"],
                },
            )

            # Step 5 — explicit issuer binding
            verified_iss = claims.get("iss", "")
            expected_issuers = [
                f"https://login.microsoftonline.com/{tenant_id}/v2.0",
                f"https://sts.windows.net/{tenant_id}/",
            ]
            if verified_iss not in expected_issuers:
                raise jwt.InvalidIssuerError(
                    f"Issuer mismatch after signature verification: {verified_iss}"
                )

            # Step 6 — audience check
            # Only the bare app_id GUID and the api:// URI are valid audiences.
            # api://{app_id}/.default is a scope designator, not a token audience.
            token_audience = claims.get("aud")
            if token_audience not in self.accepted_audiences:
                raise jwt.InvalidAudienceError(
                    f"Token audience {token_audience!r} is not accepted"
                )

            # Step 7 — token type and permissions
            self._check_permissions(claims)

            logger.debug("Token validated for user: %s", claims.get("oid", "unknown"))
            return claims

        except jwt.ExpiredSignatureError:
            raise HTTPException(
                status_code=401,
                detail="Token has expired",
                headers=self.challenge_headers("invalid_token", "The access token expired"),
            )
        except jwt.InvalidAudienceError:
            actual_aud = unverified_claims.get("aud", "unknown")
            raise HTTPException(
                status_code=401,
                detail=(
                    f"Invalid token audience. "
                    f"Expected api://{self.app_id}, got: {actual_aud}"
                ),
                headers=self.challenge_headers("invalid_token", "Invalid audience"),
            )
        except jwt.InvalidIssuerError:
            raise HTTPException(
                status_code=401,
                detail="Invalid token issuer",
                headers=self.challenge_headers("invalid_token", "Invalid issuer"),
            )
        except jwt.InvalidSignatureError:
            raise HTTPException(
                status_code=401,
                detail="Invalid token signature",
                headers=self.challenge_headers("invalid_token", "Invalid signature"),
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Token validation error: %s", exc)
            raise HTTPException(
                status_code=401,
                detail="Token validation failed",
                headers=self.challenge_headers("invalid_token", "Token validation failed"),
            )

    def _check_permissions(self, claims: Dict[str, Any]) -> None:
        """Reject ID tokens and tokens lacking the required scopes or roles."""
        scopes = str(claims.get("scp") or "").split()
        roles = claims.get("roles") or []
        if not isinstance(roles, list):
            roles = []

        if scopes:
            if not self.required_scopes or any(s in scopes for s in self.required_scopes):
                return
        elif roles and self.required_roles:
            if any(r in roles for r in self.required_roles):
                return

        raise HTTPException(
            status_code=403,
            detail="Token does not grant the required permissions",
            headers=self.challenge_headers(
                "insufficient_scope",
                "Token does not grant the required permissions",
            ),
        )

    async def validate_token_async(self, token: str) -> Dict[str, Any]:
        """Async wrapper for :meth:`validate_token`.

        Runs validation in a worker thread so JWKS fetches do not block the
        event loop.
        """
        return await run_in_threadpool(self.validate_token, token)

    # ------------------------------------------------------------------
    # FastAPI dependency
    # ------------------------------------------------------------------

    async def as_dependency(
        self, authorization: Optional[str] = Header(None)
    ) -> Dict[str, Any]:
        """FastAPI dependency that extracts and validates a Bearer token.

        Inject into route handlers::

            @app.post("/protected")
            async def handler(claims: dict = Depends(validator.as_dependency)):
                ...
        """
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(
                status_code=401,
                detail="Authentication required. Provide Authorization: Bearer <token>",
                headers=self.challenge_headers("invalid_token"),
            )
        return await self.validate_token_async(authorization[7:])

    # ------------------------------------------------------------------
    # Claim helpers
    # ------------------------------------------------------------------

    def get_user_id(self, claims: Dict[str, Any]) -> str:
        """Return ``oid`` claim, falling back to ``sub``, then ``"unknown"``."""
        return claims.get("oid", claims.get("sub", "unknown"))

    def get_user_principal_name(self, claims: Dict[str, Any]) -> Optional[str]:
        """Return ``upn`` claim, falling back to ``preferred_username``."""
        return claims.get("upn") or claims.get("preferred_username")

"""OAuth 2.1 authorization server for the MCP endpoint.

MCP clients such as claude.ai cannot be given a token by hand. They discover
this server from the 401 of /mcp, register themselves, send the user to the
web app to sign in and get tokens in return.

The tokens are ordinary KitchenOwl tokens (see models/token.py): a short-lived
access JWT and a refresh token with rotation. That way /mcp needs no second way
of authenticating and the connection shows up in the user's sessions, where it
can be revoked.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

from flask import Blueprint, Response, jsonify, redirect, request
from flask_jwt_extended import current_user, decode_token, get_jwt, jwt_required
from flask_jwt_extended.exceptions import JWTExtendedException
from jwt.exceptions import PyJWTError

from app.config import JWT_ACCESS_TOKEN_EXPIRES, app
from app.errors import ForbiddenRequest, UnauthorizedRequest, getClientIp
from app.models import OAuthClient, OAuthCode, Token, User
from .clients import (
    AUTH_METHODS,
    Client,
    clean_name,
    find_client,
    redirect_uri_error,
)
from .urls import base_url

oauth = Blueprint("oauth", __name__)
oauthWellKnown = Blueprint("oauthWellKnown", __name__)

SCOPE = "kitchenowl"


class RateLimiter:
    """Token bucket per client IP. Each worker counts on its own."""

    def __init__(self, burst: int, refill_seconds: float):
        self.burst = burst
        self.refill_seconds = refill_seconds
        self.buckets: dict[str, tuple[float, float]] = {}

    def allow(self) -> bool:
        if app.config.get("TESTING") and not app.config.get("OAUTH_TEST_RATE_LIMIT"):
            return True
        key = getClientIp() or ""
        now = time.monotonic()
        tokens, last = self.buckets.get(key, (float(self.burst), now))
        tokens = min(self.burst, tokens + (now - last) / self.refill_seconds)
        if len(self.buckets) > 10000:
            self.buckets.clear()
        if tokens < 1:
            self.buckets[key] = (tokens, now)
            return False
        self.buckets[key] = (tokens - 1, now)
        return True


register_limiter = RateLimiter(burst=10, refill_seconds=6)


@oauth.after_request
@oauthWellKnown.after_request
def add_headers(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    if not (request.endpoint or "").startswith("oauth.authorize"):
        # Browser based clients call these endpoints from their own origin
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response


def oauth_error(error: str, description: str, status: int = 400) -> Response:
    response = jsonify({"error": error, "error_description": description})
    response.status_code = status
    if status == 401:
        response.headers["WWW-Authenticate"] = 'Basic realm="KitchenOwl"'
    return response


# Discovery


@oauthWellKnown.route("/oauth-protected-resource", methods=["GET"])
@oauthWellKnown.route("/oauth-protected-resource/mcp", methods=["GET"])
def protected_resource_metadata():
    return jsonify(
        {
            "resource": base_url() + "/mcp",
            "authorization_servers": [base_url()],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [SCOPE],
            "resource_name": "KitchenOwl",
        }
    )


@oauthWellKnown.route("/oauth-authorization-server", methods=["GET"])
@oauthWellKnown.route("/oauth-authorization-server/mcp", methods=["GET"])
def authorization_server_metadata():
    base = base_url()
    return jsonify(
        {
            "issuer": base,
            "authorization_endpoint": base + "/api/oauth/authorize",
            "token_endpoint": base + "/api/oauth/token",
            "registration_endpoint": base + "/api/oauth/register",
            "revocation_endpoint": base + "/api/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": list(AUTH_METHODS),
            "revocation_endpoint_auth_methods_supported": list(AUTH_METHODS),
            "scopes_supported": [SCOPE],
            "client_id_metadata_document_supported": True,
            "authorization_response_iss_parameter_supported": True,
        }
    )


# Dynamic client registration (RFC 7591)


@oauth.route("/register", methods=["POST"])
def register():
    if not register_limiter.allow():
        return oauth_error("temporarily_unavailable", "Too many registrations", 429)
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return oauth_error("invalid_client_metadata", "Expected a JSON object")

    redirect_uris = data.get("redirect_uris")
    if not isinstance(redirect_uris, list) or not 0 < len(redirect_uris) <= 10:
        return oauth_error("invalid_redirect_uri", "redirect_uris is required")
    for uri in redirect_uris:
        if error := redirect_uri_error(uri):
            return oauth_error("invalid_redirect_uri", error)

    auth_method = data.get("token_endpoint_auth_method", "none")
    if auth_method not in AUTH_METHODS:
        return oauth_error(
            "invalid_client_metadata", "Unsupported token_endpoint_auth_method"
        )
    grant_types = data.get("grant_types", ["authorization_code"])
    if not isinstance(grant_types, list) or "authorization_code" not in grant_types:
        return oauth_error(
            "invalid_client_metadata", "Only the authorization_code grant is supported"
        )

    client, secret = OAuthClient.create(
        clean_name(data.get("client_name")),
        redirect_uris,
        with_secret=auth_method != "none",
    )
    result = {
        "client_id": client.id,
        "client_id_issued_at": int(time.time()),
        "client_name": client.name,
        "redirect_uris": client.redirect_uris,
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": auth_method,
        "scope": SCOPE,
    }
    if secret:
        result["client_secret"] = secret
        result["client_secret_expires_at"] = 0
    return jsonify(result), 201


# Authorization endpoint. Signing in and giving consent happen in the web app,
# so every way of signing in works here as well (e.g. OIDC).


class _BadRequest(Exception):
    """The client or its redirect URI is invalid: never redirect back."""


def _client_and_redirect_uri(args: Mapping[str, Any]) -> tuple[Client, str]:
    client = find_client(args.get("client_id"))
    if not client:
        raise _BadRequest(
            "Unknown client. Remove the connection in your MCP client and add it again."
        )
    redirect_uri = args.get("redirect_uri") or ""
    if redirect_uri_error(redirect_uri) or not client.allows_redirect(redirect_uri):
        raise _BadRequest("The redirect URI does not belong to this client.")
    return client, redirect_uri


def _request_error(args: Mapping[str, Any]) -> dict[str, str] | None:
    """Errors that are reported to the client."""
    if args.get("response_type", "code") != "code":
        return {
            "error": "unsupported_response_type",
            "error_description": "Only the response type code is supported",
        }
    code_challenge = args.get("code_challenge") or ""
    if (
        not isinstance(code_challenge, str)
        or not 43 <= len(code_challenge) <= 128
        or args.get("code_challenge_method", "S256") != "S256"
    ):
        return {
            "error": "invalid_request",
            "error_description": "PKCE with the S256 challenge method is required",
        }
    return None


def _callback_url(redirect_uri: str, state: Any, **params: str) -> str:
    url = urlsplit(redirect_uri)
    query = parse_qsl(url.query, keep_blank_values=True) + list(params.items())
    if state:
        query.append(("state", str(state)))
    query.append(("iss", base_url()))
    return urlunsplit(url._replace(query=urlencode(query)))


@oauth.route("/authorize", methods=["GET"])
def authorize():
    """Where clients send the browser of the user. Hands over to the web app."""
    try:
        _, redirect_uri = _client_and_redirect_uri(request.args)
    except _BadRequest as e:
        return Response(str(e), status=400, mimetype="text/plain")
    if error := _request_error(request.args):
        return redirect(_callback_url(redirect_uri, request.args.get("state"), **error))
    return redirect(base_url() + "/oauth/authorize?" + urlencode(request.args))


def _require_user_session():
    # A connected client must not be able to connect further clients
    token = Token.find_by_jti(get_jwt()["jti"])
    owner = token.refresh_token if token and token.type == "access" else token
    if not owner or owner.oauth_client_id:
        raise ForbiddenRequest("OAuth clients cannot authorize OAuth clients")


@oauth.route("/authorize/details", methods=["GET"])
@jwt_required()
def authorize_details():
    """What the web app shows the user before they decide."""
    _require_user_session()
    try:
        client, redirect_uri = _client_and_redirect_uri(request.args)
    except _BadRequest as e:
        return oauth_error("invalid_request", str(e))
    return jsonify(
        {
            "client_name": client.name,
            "redirect_host": urlsplit(redirect_uri).hostname,
        }
    )


@oauth.route("/authorize", methods=["POST"])
@jwt_required()
def authorize_decision():
    """The signed in user allows or denies the request. Returns where to go next."""
    _require_user_session()
    # The app does not send a content type, like for the rest of the API
    args = request.get_json(silent=True, force=True)
    if not isinstance(args, dict):
        return oauth_error("invalid_request", "Expected a JSON object")
    try:
        client, redirect_uri = _client_and_redirect_uri(args)
    except _BadRequest as e:
        return oauth_error("invalid_request", str(e))

    state = args.get("state")
    if error := _request_error(args):
        return jsonify({"redirect_uri": _callback_url(redirect_uri, state, **error)})
    if args.get("approve") is not True:
        return jsonify(
            {
                "redirect_uri": _callback_url(
                    redirect_uri,
                    state,
                    error="access_denied",
                    error_description="The user denied the request",
                )
            }
        )
    code = OAuthCode.create(
        current_user, client.id, client.name, redirect_uri, args["code_challenge"]
    )
    return jsonify({"redirect_uri": _callback_url(redirect_uri, state, code=code)})


# Token endpoint


def _authenticate_client() -> Client | None:
    client_id = request.form.get("client_id")
    secret = request.form.get("client_secret")
    if request.authorization and request.authorization.type == "basic":
        client_id = request.authorization.username
        secret = request.authorization.password
    client = find_client(client_id)
    return client if client and client.check_secret(secret) else None


def _token_response(user: User, refresh_model: Token, refresh_token: str):
    access_token, _ = Token.create_access_token(user, refresh_model)
    return jsonify(
        {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": int(JWT_ACCESS_TOKEN_EXPIRES.total_seconds()),
            "refresh_token": refresh_token,
            "scope": SCOPE,
        }
    )


def _find_token(token: str | None, client: Client) -> Token | None:
    """The stored token for a JWT that was issued to this client."""
    try:
        decoded = decode_token(token or "", allow_expired=True)
    except JWTExtendedException, PyJWTError, ValueError:
        return None
    if decoded.get("exp") and decoded["exp"] < time.time():
        return None
    model = Token.find_by_jti(decoded.get("jti", ""))
    if not model:
        return None
    owner = model.refresh_token if model.type == "access" else model
    return model if owner and owner.oauth_client_id == client.id else None


@oauth.route("/token", methods=["POST"])
def token():
    client = _authenticate_client()
    if not client:
        return oauth_error("invalid_client", "Unknown client or wrong secret", 401)

    grant_type = request.form.get("grant_type")
    if grant_type == "authorization_code":
        code = OAuthCode.consume(request.form.get("code", ""))
        if (
            not code
            or code.client_id != client.id
            or code.redirect_uri != request.form.get("redirect_uri")
        ):
            return oauth_error("invalid_grant", "Invalid or expired code")
        verifier = request.form.get("code_verifier", "")
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        if not hmac.compare_digest(challenge, code.code_challenge):
            return oauth_error("invalid_grant", "The code verifier does not match")
        user = User.find_by_id(code.user_id)
        if not user:
            return oauth_error("invalid_grant", "Invalid or expired code")
        refresh_token, refresh_model = Token.create_refresh_token(
            user, device=f"MCP: {code.client_name}", oauth_client_id=client.id
        )
        return _token_response(user, refresh_model, refresh_token)

    if grant_type == "refresh_token":
        old = _find_token(request.form.get("refresh_token"), client)
        if not old or old.type == "access":
            return oauth_error("invalid_grant", "Invalid refresh token")
        try:
            # Rotates the token and logs the client out if it was used before
            refresh_token, refresh_model = Token.create_refresh_token(
                old.user, oldRefreshToken=old
            )
        except UnauthorizedRequest as e:
            app.logger.warning(e)
            return oauth_error("invalid_grant", "Invalid refresh token")
        return _token_response(old.user, refresh_model, refresh_token)

    return oauth_error("unsupported_grant_type", "Unsupported grant type")


@oauth.route("/revoke", methods=["POST"])
def revoke():
    client = _authenticate_client()
    if not client:
        return oauth_error("invalid_client", "Unknown client or wrong secret", 401)
    model = _find_token(request.form.get("token"), client)
    if model:
        # Ends the whole connection, whichever of its tokens was sent
        owner = model.refresh_token if model.type == "access" else model
        owner.delete_token_familiy()
    return "", 200

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest

from app import app, db
from app.controller.oauth import clients
from app.models import OAuthClient, OAuthCode, Token

REDIRECT_URI = "https://claude.ai/api/mcp/auth_callback"
VERIFIER = "v" * 64
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest())
    .rstrip(b"=")
    .decode()
)


@pytest.fixture
def oauth_client(client, username, name, password):
    """An anonymous test client plus a user that can sign in."""
    client.post(
        "/api/onboarding",
        json={"username": username, "name": name, "password": password},
    )
    return client


def register(client, **overrides):
    data = {"client_name": "Test Client", "redirect_uris": [REDIRECT_URI]}
    data.update(overrides)
    return client.post("/api/oauth/register", json=data)


def authorize_params(client_id, **overrides):
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT_URI,
        "state": "xyz",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(overrides)
    return params


def session_headers(client, username, password):
    session = client.post(
        "/api/auth", json={"username": username, "password": password}
    ).json
    return {"Authorization": f"Bearer {session['access_token']}"}


def sign_in(client, client_id, username, password, approve=True, **overrides):
    """What the web app does once the user is signed in and has decided."""
    params = authorize_params(client_id, **overrides)
    # Sent like the app does it: JSON without a content type
    return client.post(
        "/api/oauth/authorize",
        data=json.dumps({**params, "approve": approve}),
        headers=session_headers(client, username, password),
    )


def redirect_params(response):
    """The parameters the client gets, from a redirect or a decision."""
    if response.status_code == 302:
        location = urlsplit(response.headers["Location"])
    else:
        assert response.status_code == 200, response.text
        location = urlsplit(response.json["redirect_uri"])
    return {k: v[0] for k, v in parse_qs(location.query).items()}


def get_tokens(client, username, password, **register_args):
    client_id = register(client, **register_args).json["client_id"]
    code = redirect_params(sign_in(client, client_id, username, password))["code"]
    response = client.post(
        "/api/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
        },
    )
    assert response.status_code == 200, response.text
    return client_id, response.json


def mcp_tools_list(client, token):
    return client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={"Authorization": f"Bearer {token}"} if token else {},
    )


def test_mcp_challenges_unauthenticated_requests(client):
    response = mcp_tools_list(client, None)
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == (
        'Bearer resource_metadata="http://localhost/.well-known/oauth-protected-resource/mcp"'
    )

    response = mcp_tools_list(client, "not-a-token")
    assert response.status_code == 401
    assert 'error="invalid_token"' in response.headers["WWW-Authenticate"]


def test_metadata(client):
    for path in ("oauth-protected-resource", "oauth-protected-resource/mcp"):
        resource = client.get(f"/.well-known/{path}").json
        assert resource["resource"] == "http://localhost/mcp"
        assert resource["authorization_servers"] == ["http://localhost"]

    response = client.get("/.well-known/oauth-authorization-server")
    assert response.headers["Access-Control-Allow-Origin"] == "*"
    server = response.json
    assert server["issuer"] == "http://localhost"
    assert server["authorization_endpoint"] == "http://localhost/api/oauth/authorize"
    assert server["token_endpoint"] == "http://localhost/api/oauth/token"
    assert server["registration_endpoint"] == "http://localhost/api/oauth/register"
    assert server["code_challenge_methods_supported"] == ["S256"]


def test_metadata_uses_forwarded_scheme(client):
    server = client.get(
        "/.well-known/oauth-authorization-server",
        headers={"X-Forwarded-Proto": "https", "Host": "owl.example.com"},
    ).json
    assert server["issuer"] == "https://owl.example.com"


def test_register(client):
    response = register(client)
    assert response.status_code == 201
    assert response.json["client_name"] == "Test Client"
    assert response.json["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in response.json
    assert OAuthClient.find_by_id(response.json["client_id"]) is not None

    response = register(client, token_endpoint_auth_method="client_secret_post")
    assert response.status_code == 201
    assert response.json["client_secret"]


@pytest.mark.parametrize(
    "redirect_uris",
    [
        None,
        [],
        "https://claude.ai/callback",
        ["https://evil.example.com/callback"],
        ["http://claude.ai/callback"],
        ["https://claude.ai/callback#fragment"],
        ["javascript:alert(1)"],
        ["https://claude.ai/callback", "https://evil.example.com/callback"],
    ],
)
def test_register_rejects_redirect_uris(client, redirect_uris):
    response = register(client, redirect_uris=redirect_uris)
    assert response.status_code == 400
    assert response.json["error"] == "invalid_redirect_uri"


def test_register_allows_configured_hosts(client, monkeypatch):
    monkeypatch.setenv("MCP_OAUTH_ALLOWED_REDIRECT_HOSTS", "chat.example.com")
    assert register(client, redirect_uris=["https://chat.example.com/cb"]).status_code == 201
    assert register(client).status_code == 400


def test_full_flow(oauth_client, username, password):
    client_id, tokens = get_tokens(oauth_client, username, password)
    assert tokens["token_type"] == "Bearer"
    assert tokens["expires_in"] == 15 * 60

    # The access token works for MCP
    response = mcp_tools_list(oauth_client, tokens["access_token"])
    assert response.status_code == 200
    assert response.json["result"]["tools"]

    # The connection is listed as a session of the user
    stored = Token.query.filter(Token.oauth_client_id != None).all()  # noqa: E711
    assert [t.name for t in stored] == ["MCP: Test Client"]
    assert stored[0].oauth_client_id == client_id

    # Refreshing rotates the refresh token
    response = oauth_client.post(
        "/api/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": tokens["refresh_token"],
        },
    )
    assert response.status_code == 200, response.text
    refreshed = response.json
    assert refreshed["refresh_token"] != tokens["refresh_token"]
    assert mcp_tools_list(oauth_client, refreshed["access_token"]).status_code == 200
    assert mcp_tools_list(oauth_client, tokens["access_token"]).status_code == 401

    # Revoking ends the connection
    response = oauth_client.post(
        "/api/oauth/revoke",
        data={"client_id": client_id, "token": refreshed["refresh_token"]},
    )
    assert response.status_code == 200
    assert mcp_tools_list(oauth_client, refreshed["access_token"]).status_code == 401
    response = oauth_client.post(
        "/api/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": refreshed["refresh_token"],
        },
    )
    assert response.status_code == 400
    assert response.json["error"] == "invalid_grant"


def test_redirect_carries_state_and_issuer(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    response = sign_in(oauth_client, client_id, username, password)
    assert response.json["redirect_uri"].startswith(REDIRECT_URI + "?")
    params = redirect_params(response)
    assert params["state"] == "xyz"
    assert params["iss"] == "http://localhost"


def test_deny(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    response = sign_in(oauth_client, client_id, username, password, approve=False)
    assert redirect_params(response)["error"] == "access_denied"
    assert OAuthCode.query.count() == 0


def test_browser_is_sent_to_web_app(oauth_client):
    client_id = register(oauth_client).json["client_id"]
    params = authorize_params(client_id, resource="http://localhost/mcp")
    response = oauth_client.get("/api/oauth/authorize", query_string=params)
    assert response.status_code == 302
    location = urlsplit(response.headers["Location"])
    assert location.netloc == "localhost"
    assert location.path == "/oauth/authorize"
    assert {k: v[0] for k, v in parse_qs(location.query).items()} == params


def test_authorize_details(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    headers = session_headers(oauth_client, username, password)
    response = oauth_client.get(
        "/api/oauth/authorize/details",
        query_string=authorize_params(client_id),
        headers=headers,
    )
    assert response.json == {
        "client_name": "Test Client",
        "redirect_host": "claude.ai",
    }

    response = oauth_client.get(
        "/api/oauth/authorize/details",
        query_string=authorize_params(client_id, redirect_uri="https://claude.ai/x"),
        headers=headers,
    )
    assert response.status_code == 400


def test_decision_requires_user_session(oauth_client, username, password):
    client_id, tokens = get_tokens(oauth_client, username, password)
    params = {**authorize_params(client_id), "approve": True}

    assert oauth_client.post("/api/oauth/authorize", json=params).status_code == 401
    assert (
        oauth_client.get(
            "/api/oauth/authorize/details", query_string=authorize_params(client_id)
        ).status_code
        == 401
    )

    # A connected client cannot connect further clients
    response = oauth_client.post(
        "/api/oauth/authorize",
        json=params,
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 403
    assert OAuthCode.query.count() == 0


def test_decision_validation(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    response = sign_in(oauth_client, "unknown", username, password)
    assert response.status_code == 400
    response = sign_in(
        oauth_client, client_id, username, password, redirect_uri="https://claude.ai/x"
    )
    assert response.status_code == 400
    response = sign_in(oauth_client, client_id, username, password, code_challenge="")
    assert redirect_params(response)["error"] == "invalid_request"
    assert OAuthCode.query.count() == 0


def test_authorize_validation(oauth_client):
    client_id = register(oauth_client).json["client_id"]

    # Problems with the client or redirect URI are never redirected
    response = oauth_client.get(
        "/api/oauth/authorize", query_string=authorize_params("unknown")
    )
    assert response.status_code == 400
    response = oauth_client.get(
        "/api/oauth/authorize",
        query_string=authorize_params(
            client_id, redirect_uri="https://claude.ai/other"
        ),
    )
    assert response.status_code == 400

    response = oauth_client.get(
        "/api/oauth/authorize",
        query_string=authorize_params(client_id, response_type="token"),
    )
    assert redirect_params(response)["error"] == "unsupported_response_type"
    for override in ({"code_challenge": ""}, {"code_challenge_method": "plain"}):
        response = oauth_client.get(
            "/api/oauth/authorize",
            query_string=authorize_params(client_id, **override),
        )
        assert redirect_params(response)["error"] == "invalid_request"


def test_loopback_redirect_on_any_port(oauth_client, username, password):
    client_id = register(
        oauth_client, redirect_uris=["http://127.0.0.1/callback"]
    ).json["client_id"]
    response = sign_in(
        oauth_client,
        client_id,
        username,
        password,
        redirect_uri="http://127.0.0.1:53124/callback",
    )
    assert response.json["redirect_uri"].startswith("http://127.0.0.1:53124/callback?")

    response = oauth_client.get(
        "/api/oauth/authorize",
        query_string=authorize_params(
            client_id, redirect_uri="http://127.0.0.1:53124/other"
        ),
    )
    assert response.status_code == 400


def exchange(client, client_id, code, **overrides):
    data = {
        "grant_type": "authorization_code",
        "client_id": client_id,
        "code": code,
        "redirect_uri": REDIRECT_URI,
        "code_verifier": VERIFIER,
    }
    data.update(overrides)
    return client.post("/api/oauth/token", data=data)


def test_code_needs_matching_verifier(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    code = redirect_params(sign_in(oauth_client, client_id, username, password))["code"]
    response = exchange(oauth_client, client_id, code, code_verifier="w" * 64)
    assert response.status_code == 400
    assert response.json["error"] == "invalid_grant"
    # The failed attempt used up the code
    assert exchange(oauth_client, client_id, code).status_code == 400


def test_code_is_single_use(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    code = redirect_params(sign_in(oauth_client, client_id, username, password))["code"]
    assert exchange(oauth_client, client_id, code).status_code == 200
    assert exchange(oauth_client, client_id, code).status_code == 400


def test_code_expires(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    code = redirect_params(sign_in(oauth_client, client_id, username, password))["code"]
    OAuthCode.query.update(
        {"created_at": datetime.now(timezone.utc) - timedelta(minutes=11)}
    )
    db.session.commit()
    assert exchange(oauth_client, client_id, code).status_code == 400


def test_code_is_bound_to_client(oauth_client, username, password):
    client_id = register(oauth_client).json["client_id"]
    other_id = register(oauth_client).json["client_id"]
    code = redirect_params(sign_in(oauth_client, client_id, username, password))["code"]
    assert exchange(oauth_client, other_id, code).status_code == 400


def test_client_secret(oauth_client, username, password):
    registered = register(
        oauth_client, token_endpoint_auth_method="client_secret_basic"
    ).json
    client_id = registered["client_id"]
    code = redirect_params(sign_in(oauth_client, client_id, username, password))["code"]

    response = exchange(oauth_client, client_id, code)
    assert response.status_code == 401
    assert response.json["error"] == "invalid_client"

    basic = base64.b64encode(
        f"{client_id}:{registered['client_secret']}".encode()
    ).decode()
    response = oauth_client.post(
        "/api/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
        },
        headers={"Authorization": f"Basic {basic}"},
    )
    assert response.status_code == 200


def test_refresh_token_is_bound_to_client(oauth_client, username, password):
    _, tokens = get_tokens(oauth_client, username, password)
    other_id = register(oauth_client).json["client_id"]
    response = oauth_client.post(
        "/api/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": other_id,
            "refresh_token": tokens["refresh_token"],
        },
    )
    assert response.status_code == 400

    # Neither can an app session be refreshed through OAuth
    session = oauth_client.post(
        "/api/auth", json={"username": username, "password": password}
    ).json
    response = oauth_client.post(
        "/api/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": other_id,
            "refresh_token": session["refresh_token"],
        },
    )
    assert response.status_code == 400


def test_access_token_cannot_be_used_to_refresh(oauth_client, username, password):
    client_id, tokens = get_tokens(oauth_client, username, password)
    response = oauth_client.post(
        "/api/oauth/token",
        data={
            "grant_type": "refresh_token",
            "client_id": client_id,
            "refresh_token": tokens["access_token"],
        },
    )
    assert response.status_code == 400


def test_revoke_ignores_tokens_of_others(oauth_client, username, password):
    _, tokens = get_tokens(oauth_client, username, password)
    other_id = register(oauth_client).json["client_id"]
    response = oauth_client.post(
        "/api/oauth/revoke",
        data={"client_id": other_id, "token": tokens["refresh_token"]},
    )
    assert response.status_code == 200
    assert mcp_tools_list(oauth_client, tokens["access_token"]).status_code == 200


def test_logout_in_app_ends_connection(oauth_client, username, password):
    _, tokens = get_tokens(oauth_client, username, password)
    session = oauth_client.post(
        "/api/auth", json={"username": username, "password": password}
    ).json
    token_id = Token.query.filter(Token.name == "MCP: Test Client").first().id
    response = oauth_client.delete(
        f"/api/auth/{token_id}",
        headers={"Authorization": f"Bearer {session['access_token']}"},
    )
    assert response.status_code == 200
    assert mcp_tools_list(oauth_client, tokens["access_token"]).status_code == 401


def test_register_rate_limit(client):
    app.config["OAUTH_TEST_RATE_LIMIT"] = True
    try:
        responses = [register(client) for _ in range(11)]
    finally:
        app.config["OAUTH_TEST_RATE_LIMIT"] = False
    assert [r.status_code for r in responses] == [201] * 10 + [429]


def test_cleanup(oauth_client, username, password):
    used_id, _ = get_tokens(oauth_client, username, password)
    unused_id = register(oauth_client).json["client_id"]
    pending_id = register(oauth_client).json["client_id"]
    sign_in(oauth_client, pending_id, username, password)
    assert OAuthCode.query.count() == 1

    OAuthClient.delete_unused()
    assert OAuthClient.query.count() == 3

    OAuthClient.query.update(
        {"created_at": datetime.now(timezone.utc) - timedelta(days=2)}
    )
    db.session.commit()
    OAuthClient.delete_unused()
    assert {c.id for c in OAuthClient.query.all()} == {used_id, pending_id}
    assert unused_id not in {c.id for c in OAuthClient.query.all()}

    OAuthCode.delete_expired()
    assert OAuthCode.query.count() == 1
    OAuthCode.query.update(
        {"created_at": datetime.now(timezone.utc) - timedelta(minutes=11)}
    )
    db.session.commit()
    OAuthCode.delete_expired()
    assert OAuthCode.query.count() == 0


class FakeMetadataResponse:
    def __init__(self, document, status_code=200):
        import io
        import json

        self.status_code = status_code
        self.raw = self
        self._body = io.BytesIO(json.dumps(document).encode())

    def read(self, amount, decode_content=False):
        return self._body.read(amount)


def test_client_id_metadata_document(oauth_client, username, password, monkeypatch):
    client_id = "https://claude.ai/oauth/client.json"
    document = {
        "client_id": client_id,
        "client_name": "Document Client",
        "redirect_uris": [REDIRECT_URI],
    }
    fetched = []

    def fetch(url):
        fetched.append(url)
        return FakeMetadataResponse(document)

    monkeypatch.setattr(clients, "_fetch", fetch)
    clients._metadata_cache.clear()

    response = sign_in(oauth_client, client_id, username, password)
    code = redirect_params(response)["code"]
    response = exchange(oauth_client, client_id, code)
    assert response.status_code == 200
    assert mcp_tools_list(oauth_client, response.json["access_token"]).status_code == 200
    assert Token.query.filter(Token.name == "MCP: Document Client").count() == 2
    # The document is cached
    assert fetched == [client_id]

    # Documents are only fetched from allowed hosts
    response = oauth_client.get(
        "/api/oauth/authorize",
        query_string=authorize_params("https://evil.example.com/client.json"),
    )
    assert response.status_code == 400
    assert fetched == [client_id]

    # The document has to name itself
    clients._metadata_cache.clear()
    document["client_id"] = "https://claude.ai/oauth/other.json"
    response = oauth_client.get(
        "/api/oauth/authorize", query_string=authorize_params(client_id)
    )
    assert response.status_code == 400
    clients._metadata_cache.clear()

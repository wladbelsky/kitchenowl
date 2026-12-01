from flask import request

from app.config import FRONT_URL


def base_url() -> str:
    """The public URL of this server. It is the OAuth issuer."""
    if FRONT_URL:
        return FRONT_URL.rstrip("/")
    scheme = request.headers.get("X-Forwarded-Proto", request.scheme)
    return f"{scheme.split(',')[0].strip()}://{request.host}"


def resource_metadata_url() -> str:
    return base_url() + "/.well-known/oauth-protected-resource/mcp"

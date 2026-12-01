from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Self, TYPE_CHECKING, cast

from app import db
from sqlalchemy.orm import Mapped

Model = db.Model
if TYPE_CHECKING:
    from app.models import User
    from app.helpers.db_model_base import DbModelBase

    Model = DbModelBase


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class OAuthClient(Model):
    """An OAuth client that registered itself (RFC 7591), e.g. an MCP client."""

    __tablename__ = "oauth_client"

    UNUSED_EXPIRES = timedelta(days=1)

    id: Mapped[str] = db.Column(db.String(64), primary_key=True)
    secret_hash: Mapped[str | None] = db.Column(db.String(64), nullable=True)
    name: Mapped[str] = db.Column(db.String(128), nullable=False)
    _redirect_uris: Mapped[str] = db.Column("redirect_uris", db.Text, nullable=False)

    @property
    def redirect_uris(self) -> list[str]:
        return json.loads(self._redirect_uris)

    @classmethod
    def create(
        cls, name: str, redirect_uris: list[str], with_secret: bool = False
    ) -> tuple[Self, str | None]:
        secret = secrets.token_urlsafe(32) if with_secret else None
        model = cls()
        model.id = secrets.token_urlsafe(24)
        model.secret_hash = _hash(secret) if secret else None
        model.name = name
        model._redirect_uris = json.dumps(redirect_uris)
        model.save()
        return model, secret

    def check_secret(self, secret: str | None) -> bool:
        if not self.secret_hash:
            return True
        return bool(secret) and secrets.compare_digest(
            self.secret_hash, _hash(cast(str, secret))
        )

    @classmethod
    def delete_unused(cls):
        # Registration is open to anyone, so drop clients nobody signed in with
        from app.models.token import Token

        filter_before = datetime.now(timezone.utc) - cls.UNUSED_EXPIRES
        db.session.query(cls).filter(
            cls.created_at <= filter_before,
            ~db.session.query(Token).filter(Token.oauth_client_id == cls.id).exists(),
            ~db.session.query(OAuthCode).filter(OAuthCode.client_id == cls.id).exists(),
        ).delete(synchronize_session=False)
        db.session.commit()


class OAuthCode(Model):
    """A single-use authorization code. Only its hash is stored."""

    __tablename__ = "oauth_code"

    EXPIRES = timedelta(minutes=10)

    code_hash: Mapped[str] = db.Column(db.String(64), primary_key=True)
    # Not a foreign key: clients identified by a metadata document URL are not stored
    client_id: Mapped[str] = db.Column(db.String(), nullable=False)
    client_name: Mapped[str] = db.Column(db.String(128), nullable=False)
    redirect_uri: Mapped[str] = db.Column(db.String(), nullable=False)
    code_challenge: Mapped[str] = db.Column(db.String(128), nullable=False)
    user_id: Mapped[int] = db.Column(
        db.Integer, db.ForeignKey("user.id"), nullable=False, index=True
    )

    user: Mapped["User"] = cast(
        Mapped["User"], db.relationship("User", back_populates="oauth_codes")
    )

    @classmethod
    def create(
        cls,
        user: "User",
        client_id: str,
        client_name: str,
        redirect_uri: str,
        code_challenge: str,
    ) -> str:
        code = secrets.token_urlsafe(32)
        model = cls()
        model.code_hash = _hash(code)
        model.client_id = client_id
        model.client_name = client_name
        model.redirect_uri = redirect_uri
        model.code_challenge = code_challenge
        model.user_id = user.id
        model.save()
        return code

    @classmethod
    def consume(cls, code: str) -> Self | None:
        """Returns the code if it is valid. It cannot be used again afterwards."""
        code_hash = _hash(code)
        model = cls.query.filter(cls.code_hash == code_hash).first()
        if not model:
            return None
        db.session.expunge(model)
        # The delete decides who wins if two requests redeem the code at once
        deleted = db.session.query(cls).filter(cls.code_hash == code_hash).delete()
        db.session.commit()
        expired = (
            model.created_at.replace(tzinfo=timezone.utc)
            <= datetime.now(timezone.utc) - cls.EXPIRES
        )
        return model if deleted == 1 and not expired else None

    @classmethod
    def delete_expired(cls):
        filter_before = datetime.now(timezone.utc) - cls.EXPIRES
        db.session.query(cls).filter(cls.created_at <= filter_before).delete()
        db.session.commit()

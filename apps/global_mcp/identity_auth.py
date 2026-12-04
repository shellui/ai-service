"""Verify identity-global access tokens on dashboard APIs.

These are RS256 JWTs issued by identity-global (aud typically shellui), not the
MCP access tokens or saas API tokens this service mints. Each view must scope
rows to the verified subject.
"""

from __future__ import annotations

import logging

import jwt
from django.conf import settings
from rest_framework import authentication, exceptions

from apps.global_mcp.oidc import _jwks

logger = logging.getLogger(__name__)


class GlobalIdentityUser:
    """Authenticated identity-global account.

    The subject is ``sub``, or ``user_id`` when ``sub`` is absent. It is paired
    with ``iss`` because a subject is not unique across regions.
    """

    def __init__(self, claims: dict):
        self.sub = _access_subject(claims)
        self.iss = str(claims.get('iss') or '').strip()
        self.email = str(claims.get('email') or '').strip()
        self.claims = claims
        self.is_authenticated = True

    def __str__(self) -> str:
        return self.sub


def identity_audience() -> str:
    return str(getattr(settings, 'GLOBAL_IDENTITY_AUDIENCE', '') or '').strip() or 'shellui'


def _subject_claim(value: object) -> str | None:
    """Non-empty string, or a positive int as a string. None when missing or blank."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        return text or None
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise jwt.InvalidTokenError('Token subject is invalid.')
    return str(value)


def _access_subject(claims: dict) -> str:
    """``sub``, or ``user_id`` when ``sub`` is absent. Does not change ``claims``.

    Both present and different is refused. The result is not unique across
    regions, so the token must also carry ``iss``.
    """
    sub = _subject_claim(claims.get('sub'))
    user_id = _subject_claim(claims.get('user_id'))
    if sub and user_id and sub != user_id:
        raise jwt.InvalidTokenError('Token subject does not match user_id.')
    subject = sub or user_id
    if not subject:
        raise jwt.InvalidTokenError('Token is missing a subject.')
    issuer = claims.get('iss')
    if not isinstance(issuer, str) or not issuer.strip():
        raise jwt.InvalidTokenError('Token is missing an issuer.')
    return subject


def decode_identity_access_token(raw: str) -> dict:
    """Decode an identity-global access token with the pinned or fetched JWKS."""
    if not raw or raw.count('.') != 2:
        raise jwt.InvalidTokenError('Token is not a JWT.')
    header = jwt.get_unverified_header(raw)
    kid = header.get('kid')
    key = None
    for jwk in _jwks().get('keys') or []:
        if kid and jwk.get('kid') != kid:
            continue
        key = jwt.PyJWK.from_dict(jwk).key
        break
    if key is None:
        raise jwt.InvalidTokenError('identity-global signing key was not found.')
    issuer = str(getattr(settings, 'GLOBAL_IDENTITY_ISSUER', '') or '').strip().rstrip('/') or None
    audience = identity_audience()
    options = {'require': ['exp', 'iss']}
    kwargs: dict = {'algorithms': ['RS256'], 'options': options}
    if audience:
        kwargs['audience'] = audience
    if issuer:
        kwargs['issuer'] = issuer
    claims = jwt.decode(raw, key=key, **kwargs)
    if 'scope' in claims:
        scope = claims.get('scope')
        if not isinstance(scope, str) or not scope.strip():
            raise jwt.InvalidTokenError('Token scope is invalid.')
    if 'token_type' in claims and claims.get('token_type') != 'access':
        raise jwt.InvalidTokenError('Token is not an identity-global access token.')
    if 'nonce' in claims:
        raise jwt.InvalidTokenError('Token is not an identity-global access token.')
    _access_subject(claims)
    return claims


class GlobalIdentityAuthentication(authentication.BaseAuthentication):
    """Bearer JWT from identity-global, used by the dashboard session."""

    keyword = 'Bearer'

    def authenticate(self, request):
        header = authentication.get_authorization_header(request).decode('utf-8')
        if not header:
            return None
        parts = header.split()
        if len(parts) == 0:
            return None
        if parts[0] != self.keyword or len(parts) != 2:
            return None
        try:
            claims = decode_identity_access_token(parts[1])
        except jwt.ExpiredSignatureError as exc:
            raise exceptions.AuthenticationFailed('Token has expired.') from exc
        except jwt.PyJWTError as exc:
            logger.info('global_identity_auth_failed reason=%s', type(exc).__name__)
            raise exceptions.AuthenticationFailed('The access token is not valid.') from exc
        return (GlobalIdentityUser(claims), parts[1])

    def authenticate_header(self, request):
        return 'Bearer realm="shellui", error="invalid_token"'

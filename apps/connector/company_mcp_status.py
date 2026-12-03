"""Read the per-company MCP policy from identity-service."""

from __future__ import annotations

import logging
from typing import Literal

import requests
from django.conf import settings
from django.core.cache import cache
from shellui_django.mcp.internal import InternalAssertionError

from apps.connector.mcp_identity import _identity_audience, _identity_origin, _revocation_headers

logger = logging.getLogger(__name__)

_http_get = requests.get

STATUS_PATH = '/api/v1/mcp/internal/company-mcp-status'
CACHE_PREFIX = 'mcp:company_mcp_enabled:'
CACHE_SECONDS = 15
UNAVAILABLE_CACHE_SECONDS = 3
HTTP_TIMEOUT = (1, 2)

CompanyMcpPolicy = Literal['enabled', 'disabled', 'unavailable']


def _cache_key(company_id: int) -> str:
    return f'{CACHE_PREFIX}{int(company_id)}'


def fetch_company_mcp_policy(company_id: int) -> CompanyMcpPolicy:
    """Ask identity whether this company allows MCP.

    ``unavailable`` means the check could not run and is cached briefly.
    A missing company (404) is treated as ``enabled``. Identity 0.16.2 must be
    deployed first: an older identity also answers 404, so the gate stays open.
    """
    cid = int(company_id)
    cached = cache.get(_cache_key(cid))
    if cached in ('enabled', 'disabled', 'unavailable'):
        return cached
    origin = _identity_origin()
    if not origin:
        cache.set(_cache_key(cid), 'unavailable', UNAVAILABLE_CACHE_SECONDS)
        return 'unavailable'
    url = f'{origin}{STATUS_PATH}'
    try:
        headers = _revocation_headers(origin)
    except InternalAssertionError:
        logger.warning('MCP company policy check failed: service assertion signing is not configured')
        cache.set(_cache_key(cid), 'unavailable', UNAVAILABLE_CACHE_SECONDS)
        return 'unavailable'
    try:
        response = _http_get(
            url,
            params={'company_id': cid},
            headers=headers,
            timeout=HTTP_TIMEOUT,
        )
    except requests.RequestException:
        logger.warning('MCP company policy check failed company_id=%s', cid)
        cache.set(_cache_key(cid), 'unavailable', UNAVAILABLE_CACHE_SECONDS)
        return 'unavailable'
    if response.status_code == 404:
        # Identity without this endpoint (before 0.16.2) also answers 404.
        # Deploy identity 0.16.2 first. Unknown companies stay enabled.
        cache.set(_cache_key(cid), 'enabled', CACHE_SECONDS)
        return 'enabled'
    if response.status_code != 200:
        logger.warning(
            'MCP company policy check rejected: status=%s company_id=%s',
            response.status_code,
            cid,
        )
        cache.set(_cache_key(cid), 'unavailable', UNAVAILABLE_CACHE_SECONDS)
        return 'unavailable'
    try:
        payload = response.json()
    except ValueError:
        cache.set(_cache_key(cid), 'unavailable', UNAVAILABLE_CACHE_SECONDS)
        return 'unavailable'
    if not isinstance(payload, dict) or payload.get('mcp_enabled') is not True:
        cache.set(_cache_key(cid), 'disabled', CACHE_SECONDS)
        return 'disabled'
    cache.set(_cache_key(cid), 'enabled', CACHE_SECONDS)
    return 'enabled'


def company_mcp_is_disabled(company_id: int) -> bool | None:
    """True when MCP is off, False when on, None when identity could not be reached."""
    policy = fetch_company_mcp_policy(company_id)
    if policy == 'disabled':
        return True
    if policy == 'enabled':
        return False
    return None

"""Company MCP policy: refuse the gateway when identity says MCP is off."""

from __future__ import annotations

import json
import time
from unittest.mock import Mock, patch

import jwt
import requests

from django.core.cache import cache
from django.test import Client, TestCase, override_settings

from apps.connector.company_mcp_status import CACHE_SECONDS, fetch_company_mcp_policy

MCP_ACCEPT = 'application/json, text/event-stream'
HS256_SECRET = 'test-hs256-secret-for-company-mcp-status-tests'


def _agent_token(*, company_id: int = 10, issuer: str = 'https://identity.test') -> str:
    now = int(time.time())
    claims = {
        'token_type': 'access',
        'sub': 'agent:agent-a',
        'agent_id': 'agent-a',
        'company_id': company_id,
        'scope': 'ai storage',
        'mcp_access': 'full',
        'mcp_read': 'safe',
        'mcp_destructive': False,
        'aud': f'https://ai.test/c/{company_id}/mcp',
        'iss': issuer,
        'iat': now,
        'exp': now + 3600,
    }
    return jwt.encode(claims, HS256_SECRET, algorithm='HS256')


@override_settings(
    DEBUG=True,
    IDENTITY_ISSUER='https://identity.test',
    IDENTITY_SERVICE_URL='https://identity.test',
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': 'ai-company-mcp-status-tests',
        }
    },
)
class CompanyMcpStatusFetchTests(TestCase):
    def setUp(self):
        cache.clear()

    def test_fetch_disabled_and_enabled(self):
        headers = {'Authorization': 'Bearer test'}
        with (
            patch('apps.connector.company_mcp_status._revocation_headers', return_value=headers),
            patch('apps.connector.company_mcp_status._http_get') as get,
        ):
            disabled = Mock()
            disabled.status_code = 200
            disabled.json.return_value = {'company_id': 10, 'mcp_enabled': False}
            get.return_value = disabled
            self.assertEqual(fetch_company_mcp_policy(10), 'disabled')
            get.assert_called_once()

            cache.clear()
            enabled = Mock()
            enabled.status_code = 200
            enabled.json.return_value = {'company_id': 10, 'mcp_enabled': True}
            get.return_value = enabled
            self.assertEqual(fetch_company_mcp_policy(10), 'enabled')
            self.assertEqual(CACHE_SECONDS, 5)
            self.assertEqual(cache.get('mcp:company_mcp_enabled:10'), 'enabled')

    def test_missing_company_is_unavailable(self):
        with (
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch('apps.connector.company_mcp_status._http_get') as get,
        ):
            missing = Mock()
            missing.status_code = 404
            get.return_value = missing
            self.assertEqual(fetch_company_mcp_policy(99), 'unavailable')
            self.assertEqual(get.call_count, 1)
            self.assertIs(get.call_args.kwargs.get('allow_redirects'), False)

    def test_redirect_is_not_followed(self):
        with (
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch('apps.connector.company_mcp_status._http_get') as get,
        ):
            moved = Mock()
            moved.status_code = 302
            get.return_value = moved
            self.assertEqual(fetch_company_mcp_policy(10), 'unavailable')
            self.assertEqual(get.call_count, 1)
            self.assertIs(get.call_args.kwargs.get('allow_redirects'), False)

    def test_identity_error_is_unavailable_and_cached(self):
        with (
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch('apps.connector.company_mcp_status._http_get') as get,
        ):
            get.side_effect = requests.ConnectionError('down')
            self.assertEqual(fetch_company_mcp_policy(10), 'unavailable')
            self.assertEqual(fetch_company_mcp_policy(10), 'unavailable')
            get.assert_called_once()


@override_settings(
    DEBUG=True,
    JWT_HS256_FALLBACK_SECRET=HS256_SECRET,
    IDENTITY_ISSUER='https://identity.test',
    IDENTITY_AUDIENCE='shellui-test',
    IDENTITY_SERVICE_URL='https://identity.test',
    IDENTITY_JWKS_SOURCE='document',
    IDENTITY_JWKS_DOCUMENT={'keys': []},
    AI_PUBLIC_URL='https://ai.test',
    AUTH_RATE_LIMIT_ENABLED=False,
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': 'ai-company-mcp-endpoint-tests',
        }
    },
)
class CompanyMcpDisabledEndpointTests(TestCase):
    def setUp(self):
        cache.clear()
        self.client = Client()
        revoked = patch('apps.connector.mcp_views.agent_is_revoked', return_value=False)
        revoked.start()
        self.addCleanup(revoked.stop)

    def _auth(self):
        return {
            'HTTP_AUTHORIZATION': f'Bearer {_agent_token()}',
            'HTTP_ACCEPT': MCP_ACCEPT,
        }

    def test_unauthenticated_request_does_not_check_policy(self):
        with patch('apps.connector.mcp_views.company_mcp_is_disabled') as policy:
            response = self.client.post(
                '/c/10/mcp',
                data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}),
                content_type='application/json',
            )
        self.assertEqual(response.status_code, 401)
        policy.assert_not_called()

    def test_endpoint_refuses_when_mcp_is_disabled(self):
        from apps.connector.company_mcp_status import company_mcp_is_disabled as real_policy

        disabled = Mock()
        disabled.status_code = 200
        disabled.json.return_value = {'company_id': 10, 'mcp_enabled': False}
        with (
            patch('apps.connector.mcp_views.company_mcp_is_disabled', side_effect=real_policy),
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch('apps.connector.company_mcp_status._http_get', return_value=disabled) as get,
        ):
            response = self.client.post(
                '/c/10/mcp',
                data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}),
                content_type='application/json',
                **self._auth(),
            )
            probed = self.client.get('/c/10/mcp', **self._auth())
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {'error': 'mcp_disabled'})
        self.assertEqual(probed.status_code, 403)
        self.assertEqual(probed.json(), {'error': 'mcp_disabled'})
        get.assert_called()

    def test_endpoint_unavailable_when_identity_cannot_be_reached(self):
        from apps.connector.company_mcp_status import company_mcp_is_disabled as real_policy

        with (
            patch('apps.connector.mcp_views.company_mcp_is_disabled', side_effect=real_policy),
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch(
                'apps.connector.company_mcp_status._http_get',
                side_effect=requests.ConnectionError('down'),
            ),
        ):
            response = self.client.post(
                '/c/10/mcp',
                data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}),
                content_type='application/json',
                **self._auth(),
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'error': 'identity_unavailable'})

    def test_endpoint_unavailable_when_identity_returns_404(self):
        from apps.connector.company_mcp_status import company_mcp_is_disabled as real_policy

        missing = Mock()
        missing.status_code = 404
        with (
            patch('apps.connector.mcp_views.company_mcp_is_disabled', side_effect=real_policy),
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch('apps.connector.company_mcp_status._http_get', return_value=missing) as get,
        ):
            response = self.client.post(
                '/c/10/mcp',
                data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}),
                content_type='application/json',
                **self._auth(),
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'error': 'identity_unavailable'})
        self.assertEqual(get.call_count, 1)
        self.assertIs(get.call_args.kwargs.get('allow_redirects'), False)

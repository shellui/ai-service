"""Company MCP policy: refuse the gateway when identity says MCP is off."""

from __future__ import annotations

import json
from unittest.mock import Mock, patch

import requests

from django.core.cache import cache
from django.test import Client, TestCase, override_settings

from apps.connector.company_mcp_status import fetch_company_mcp_policy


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

    def test_missing_company_is_enabled(self):
        with (
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch('apps.connector.company_mcp_status._http_get') as get,
        ):
            missing = Mock()
            missing.status_code = 404
            get.return_value = missing
            self.assertEqual(fetch_company_mcp_policy(99), 'enabled')

    def test_identity_error_is_unavailable(self):
        with (
            patch('apps.connector.company_mcp_status._revocation_headers', return_value={}),
            patch('apps.connector.company_mcp_status._http_get') as get,
        ):
            get.side_effect = requests.ConnectionError('down')
            self.assertEqual(fetch_company_mcp_policy(10), 'unavailable')


@override_settings(
    DEBUG=True,
    IDENTITY_ISSUER='https://identity.test',
    IDENTITY_SERVICE_URL='https://identity.test',
    AI_PUBLIC_URL='https://ai.test',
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

    def test_endpoint_refuses_when_mcp_is_disabled(self):
        with patch('apps.connector.mcp_views.company_mcp_is_disabled', return_value=True):
            response = self.client.post(
                '/c/10/mcp',
                data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}),
                content_type='application/json',
            )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json(), {'error': 'mcp_disabled'})

        with patch('apps.connector.mcp_views.company_mcp_is_disabled', return_value=True):
            probed = self.client.get('/c/10/mcp')
        self.assertEqual(probed.status_code, 403)
        self.assertEqual(probed.json(), {'error': 'mcp_disabled'})

    def test_endpoint_unavailable_when_identity_cannot_be_reached(self):
        with patch('apps.connector.mcp_views.company_mcp_is_disabled', return_value=None):
            response = self.client.post(
                '/c/10/mcp',
                data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}),
                content_type='application/json',
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {'error': 'identity_unavailable'})

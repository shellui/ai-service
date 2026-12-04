"""Aggregated ai-service /mcp gateway tests."""

from __future__ import annotations

import json
import logging
import time
from unittest.mock import Mock, patch

import jwt
import requests
from django.core.cache import cache
from django.test import Client, SimpleTestCase, TestCase, override_settings

from apps.authapi.ai_service_jwks import (
    compute_rsa_kid,
    generate_rsa_key_pair,
    load_ai_service_signing_key,
)

_PRIVATE, _PUBLIC = generate_rsa_key_pair(key_size=2048)
_SIGNING = load_ai_service_signing_key(private_pem=_PRIVATE, kid=compute_rsa_kid(_PUBLIC))

AI_MCP = 'https://ai.test/c/10/mcp'
STORAGE_MCP = 'https://storage.test/mcp'
IDENTITY_MCP = 'https://identity.test/mcp'
MCP_ACCEPT = 'application/json, text/event-stream'


def _rpc(method: str, **params):
    return json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params or {}})


def _agent_token(
    *,
    secret: str,
    issuer: str,
    resource: str = AI_MCP,
    agent_id: str = 'agent-a',
    company_id: int = 10,
    scope: str = 'ai storage',
    company_name: str | None = None,
    global_company_id: str | None = None,
    grant_version: int | None = None,
    company_binding_version: int | None = None,
    global_agent_id: str | None = None,
    mcp_destructive: bool = False,
) -> str:
    now = int(time.time())
    claims = {
        'token_type': 'access',
        'sub': f'agent:{agent_id}',
        'agent_id': agent_id,
        'company_id': company_id,
        'scope': scope,
        'mcp_access': 'full',
        'mcp_read': 'safe',
        'mcp_destructive': mcp_destructive,
        'aud': resource,
        'iss': issuer,
        'iat': now,
        'exp': now + 3600,
    }
    if company_name:
        claims['company_name'] = company_name
    if global_company_id is not None:
        claims['global_company_id'] = global_company_id
    if grant_version is not None:
        claims['grant_version'] = grant_version
    if company_binding_version is not None:
        claims['company_binding_version'] = company_binding_version
    if global_agent_id is not None:
        claims['global_agent_id'] = global_agent_id
    return jwt.encode(claims, secret, algorithm='HS256')


EMAIL_LEGACY_TOOLS = {
    'jsonrpc': '2.0',
    'id': 1,
    'result': {
        'tools': [
            {
                'name': 'api_v1_messages_list',
                'description': 'List messages',
                'inputSchema': {
                    'type': 'object',
                    'properties': {
                        'path': {'type': 'string', 'const': '/api/v1/messages/'},
                        'method': {'type': 'string', 'enum': ['GET']},
                        'query': {
                            'type': 'object',
                            'additionalProperties': False,
                            'properties': {
                                'company_id': {'type': 'integer'},
                                'mailbox': {'type': 'string'},
                            },
                            'required': ['company_id'],
                        },
                    },
                    'required': ['path', 'method'],
                    'additionalProperties': False,
                },
                '_meta': {
                    'operationId': 'api_v1_messages_list',
                    'path': '/api/v1/messages/',
                    'method': 'get',
                    'query_fields': ['company_id', 'mailbox'],
                    'query_required': ['company_id'],
                },
            },
            {
                'name': 'api_v1_actions_event_log_retrieve',
                'description': 'Event log',
                '_meta': {
                    'operationId': 'api_v1_actions_event_log_retrieve',
                    'path': '/api/v1/actions/event_log/',
                    'method': 'get',
                },
            },
        ],
    },
}


@override_settings(
    DEBUG=True,
    JWT_HS256_FALLBACK_SECRET='test-hs256-secret-for-mcp-gateway-tests-only',
    IDENTITY_ISSUER='https://identity.test',
    IDENTITY_AUDIENCE='shellui-test',
    IDENTITY_JWKS_URL='http://localhost:8000/.well-known/jwks.json',
    STORAGE_SERVICE_URL='https://storage.test',
    IDENTITY_SERVICE_URL='https://identity.test',
    EMAIL_SERVICE_URL='https://email.test',
    EMAIL_SERVICE_API_KEY='esk_test_gateway_route_cache',  # gitleaks:allow
    AI_PUBLIC_URL='https://ai.test',
    AI_SERVICE_SIGNING_KEY=_SIGNING,
    AI_SERVICE_ISSUER='https://ai.test',
    AUTH_RATE_LIMIT_ENABLED=False,
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
            'LOCATION': 'ai-mcp-gateway-tests',
        }
    },
)
@patch('apps.connector.mcp_views.identity_revocation_unavailable', return_value=False)
class McpGatewayTests(TestCase):
    def setUp(self):
        cache.clear()
        # No identity in unit tests: treat agents as not revoked unless a test says otherwise.
        revoked = patch('apps.connector.mcp_views.agent_is_revoked', return_value=False)
        revoked.start()
        self.addCleanup(revoked.stop)
        policy = patch('apps.connector.mcp_views.company_mcp_is_disabled', return_value=False)
        policy.start()
        self.addCleanup(policy.stop)
        self.client = Client()
        self.secret = 'test-hs256-secret-for-mcp-gateway-tests-only'
        self.issuer = 'https://identity.test'

    def _auth(self, token: str) -> dict:
        return {'HTTP_AUTHORIZATION': f'Bearer {token}', 'HTTP_ACCEPT': MCP_ACCEPT}

    def test_auth_required(self, _rev_ok):
        response = self.client.post('/c/10/mcp', data=_rpc('tools/list'), content_type='application/json')
        self.assertEqual(response.status_code, 401)

    def test_streamable_http_delete_session_is_noop(self, _rev_ok):
        """Hermes ends Streamable HTTP sessions with DELETE; reject with 405 and it fails closed."""
        token = _agent_token(secret=self.secret, issuer=self.issuer)
        unauthorized = self.client.delete('/c/10/mcp', HTTP_MCP_SESSION_ID='sess-1')
        self.assertEqual(unauthorized.status_code, 401)
        response = self.client.delete(
            '/c/10/mcp',
            HTTP_MCP_SESSION_ID='sess-1',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.content, b'')

    def test_wrong_audience_rejected(self, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer, resource=STORAGE_MCP)
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 401)

    @patch('apps.connector.mcp_views.agent_is_revoked', return_value=True)
    def test_revoked_agent_blocked(self, _revoked, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer)
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'agent_revoked')

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('shellui_django.mcp.gateway.requests.post')
    def test_tenant_isolation_scopes_downstream_fetch(self, post, _mint, _rev_ok):
        storage_tools = {
            'jsonrpc': '2.0',
            'id': 1,
            'result': {'tools': [{'name': 'list_buckets', 'description': 'List'}]},
        }

        def side_effect(url, **kwargs):
            resp = Mock()
            resp.status_code = 200
            resp.json.return_value = storage_tools
            return resp

        post.side_effect = side_effect
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200)
        names = {t['name'] for t in response.json()['result']['tools']}
        self.assertNotIn('storage_list_buckets', names)
        post.assert_not_called()

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('shellui_django.mcp.gateway.requests.post')
    def test_tools_list_includes_remote_when_allowed(self, post, _mint, _rev_ok):
        storage_tools = {
            'jsonrpc': '2.0',
            'id': 1,
            'result': {'tools': [{'name': 'list_buckets', 'description': 'List'}]},
        }

        def side_effect(url, **kwargs):
            resp = Mock()
            resp.status_code = 200
            resp.json.return_value = storage_tools
            return resp

        post.side_effect = side_effect
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai storage')
        response = self.client.post(
            '/c/10/mcp?tools=all',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200, response.content)
        names = {t['name'] for t in response.json()['result']['tools']}
        self.assertIn('storage_list_buckets', names)
        self.assertNotIn('list_buckets', names)
        self.assertIn('ai_list_services', names)
        self.assertNotIn('list_services', names)
        for n in names:
            self.assertNotIn('api_v1', n)
            self.assertNotIn('__', n)

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('shellui_django.mcp.gateway.requests.post', side_effect=requests.Timeout('slow'))
    def test_downstream_timeout_omits_remote_tools(self, _post, _mint, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai storage')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200)
        names = {t['name'] for t in response.json()['result']['tools']}
        self.assertNotIn('storage_list_buckets', names)

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='mcp-test-token-leak-check')
    @patch('apps.connector.mcp_views.requests.post', side_effect=ConnectionError('down'))
    def test_gateway_logs_never_include_bearer_token(self, _post, _mint, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai storage')
        with self.assertLogs('apps.connector.mcp_views', level='WARNING') as logs:
            self.client.post(
                '/c/10/mcp',
                data=_rpc('tools/call', name='storage_list_buckets'),
                content_type='application/json',
                **self._auth(token),
            )
        joined = '\n'.join(logs.output)
        self.assertNotIn('mcp-test-token-leak-check', joined)
        self.assertNotIn('Bearer', joined)

    def test_legacy_downstream_name_is_canonicalized_on_export(self, _rev_ok):
        from apps.connector.mcp_views import prefixed_tool_catalog

        routes: dict[str, tuple[str, str]] = {}

        def remember(export_name: str, route: dict) -> None:
            routes[export_name] = (route['service_id'], route['downstream_name'])

        remote = {
            'identity': [{'name': 'api_v1_users_list', 'description': 'List users'}],
        }
        names = [t['name'] for t in prefixed_tool_catalog([], remote, remember_route=remember)]
        self.assertEqual(names, ['identity_list_users'])
        self.assertEqual(routes['identity_list_users'], ('identity', 'api_v1_users_list'))

    def test_every_downstream_tool_gets_service_prefix(self, _rev_ok):
        from apps.connector.mcp_views import prefixed_tool_catalog

        local = [{'name': 'dup_tool', 'description': 'local'}]
        remote = {
            'storage': [{'name': 'dup_tool'}, {'name': 'unique_tool'}],
            'identity': [{'name': 'unique_tool'}],
        }
        names = [t['name'] for t in prefixed_tool_catalog(local, remote)]
        self.assertEqual(
            names,
            ['ai_dup_tool', 'storage_dup_tool', 'storage_unique_tool', 'identity_unique_tool'],
        )

    def test_list_services_tools_call(self, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer)
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='ai_list_services', arguments={}),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertNotIn('error', body.get('result') or body)

    def test_cached_export_tool_resolves_ai_list_services(self, _rev_ok):
        """Gate/audit must resolve local exports the same way as tools/list (prefix + collision rules)."""
        from apps.connector.mcp_views import _get_server

        row = _get_server()._cached_export_tool('ai_list_services')
        self.assertIsNotNone(row)
        meta = row.get('_meta') if isinstance(row, dict) else {}
        self.assertTrue(str(meta.get('path') or '').strip())
        self.assertTrue(str(meta.get('method') or '').strip())

    def test_route_resolves_from_tools_catalog_without_route_cache(self, _rev_ok):
        from apps.connector.mcp_views import _get_server, _mcp_agent_claims, tools_list_cache_key

        claims = _mcp_agent_claims.set({'company_id': 10})
        cache.set(
            tools_list_cache_key(10, 'https://storage.test/mcp'),
            [{'name': 'list_buckets', 'description': 'List'}],
        )
        server = _get_server()
        self.addCleanup(_mcp_agent_claims.reset, claims)
        self.assertEqual(
            server._lookup_route('storage_list_buckets'),
            {'service_id': 'storage', 'downstream_name': 'list_buckets'},
        )
        self.assertIsNone(server._lookup_route('list_buckets'))
        self.assertIsNone(server._lookup_route('unknown_tool'))
        self.assertIsNone(server._lookup_route('ai_list_services'))
        self.assertIsNone(server._lookup_route('list_services'))

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('shellui_django.mcp.gateway.requests.post')
    def test_legacy_downstream_name_forwarded_after_route_cache_cleared(self, post, _mint, _rev_ok):
        forwarded: dict[str, str] = {}

        def side_effect(url, **kwargs):
            resp = Mock()
            resp.status_code = 200
            payload = kwargs.get('json') or {}
            if payload.get('method') == 'tools/call':
                forwarded['name'] = payload.get('params', {}).get('name')
                resp.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'content': []}}
            else:
                resp.json.return_value = EMAIL_LEGACY_TOOLS
            return resp

        post.side_effect = side_effect
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai email')
        list_response = self.client.post(
            '/c/10/mcp?tools=all',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(list_response.status_code, 200, list_response.content)
        names = {t['name'] for t in list_response.json()['result']['tools']}
        self.assertIn('email_list_messages', names)
        self.assertIn('email_get_action_event_log', names)

        from apps.connector.mcp_views import route_cache_key

        cache.delete(route_cache_key(10, 'email_list_messages'))
        cache.delete(route_cache_key(10, 'email_get_action_event_log'))

        call_response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='email_list_messages', arguments={}),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(call_response.status_code, 200, call_response.content)
        self.assertEqual(forwarded['name'], 'api_v1_messages_list')

        from apps.connector.mcp_views import route_cache_key, tools_list_cache_key

        cache.delete(route_cache_key(10, 'email_get_action_event_log'))
        cache.delete(tools_list_cache_key(10, 'https://email.test/mcp'))

        self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='email_get_action_event_log', arguments={}),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(forwarded['name'], 'api_v1_actions_event_log_retrieve')

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('shellui_django.mcp.gateway.requests.post')
    def test_gateway_tools_list_hides_company_id_and_call_injects_from_token(self, post, _mint, _rev_ok):
        forwarded_args: dict = {}

        def side_effect(url, **kwargs):
            resp = Mock()
            resp.status_code = 200
            payload = kwargs.get('json') or {}
            if payload.get('method') == 'tools/call':
                forwarded_args.update(payload.get('params', {}).get('arguments') or {})
                resp.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'content': []}}
            else:
                resp.json.return_value = EMAIL_LEGACY_TOOLS
            return resp

        post.side_effect = side_effect
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            scope='ai email',
            company_name='Acme',
        )
        list_response = self.client.post(
            '/c/10/mcp?tools=all',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(list_response.status_code, 200, list_response.content)
        tools = list_response.json()['result']['tools']
        email_tool = next(t for t in tools if t['name'] == 'email_list_messages')
        props = email_tool['inputSchema']['properties']
        self.assertNotIn('path', props)
        self.assertNotIn('method', props)
        self.assertNotIn('company_id', props)
        self.assertIn('mailbox', props)
        self.assertIn('(Acme)', email_tool['title'])
        self.assertTrue(email_tool['title'].startswith('Email:'))
        self.assertNotIn('API V1', email_tool['title'])
        self.assertIn('company Acme', email_tool['description'])

        call_response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='email_list_messages', arguments={'query': {'mailbox': 'inbox'}}),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(call_response.status_code, 200, call_response.content)
        self.assertEqual(forwarded_args.get('query', {}).get('company_id'), '10')
        self.assertEqual(forwarded_args.get('query', {}).get('mailbox'), 'inbox')
        self.assertEqual(forwarded_args.get('method'), 'GET')
        self.assertEqual(forwarded_args.get('path'), '/api/v1/messages/')

        flat = self.client.post(
            '/c/10/mcp',
            data=_rpc(
                'tools/call',
                name='email_list_messages',
                arguments={'method': 'DELETE', 'path': '/evil', 'mailbox': 'archive'},
            ),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(flat.status_code, 200, flat.content)
        self.assertFalse(flat.json()['result'].get('isError'), flat.content)
        self.assertEqual(forwarded_args.get('method'), 'GET')
        self.assertEqual(forwarded_args.get('path'), '/api/v1/messages/')
        self.assertEqual(forwarded_args.get('query', {}).get('mailbox'), 'archive')

        bad = self.client.post(
            '/c/10/mcp',
            data=_rpc(
                'tools/call',
                name='email_list_messages',
                arguments={'query': {'company_id': 99, 'mailbox': 'inbox'}},
            ),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(bad.status_code, 200)
        self.assertIn('error', bad.json())

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('shellui_django.mcp.gateway.requests.post')
    def test_unprefixed_downstream_call_is_unknown(self, post, _mint, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai storage')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='list_buckets'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('error', response.json())
        post.assert_not_called()

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('apps.connector.mcp_views.requests.post')
    def test_forward_tool_call_scope_forbidden_uses_negative_32603(self, post, _mint, _rev_ok):
        from apps.connector.mcp_views import route_cache_key, tools_list_cache_key

        cache.set(
            tools_list_cache_key(10, 'https://storage.test/mcp'),
            [
                {
                    'name': 'list_buckets',
                    'description': 'List',
                    '_meta': {'method': 'get', 'path': '/buckets/'},
                }
            ],
        )
        cache.set(
            route_cache_key(10, 'storage_list_buckets'),
            {'service_id': 'storage', 'downstream_name': 'list_buckets'},
        )
        post.side_effect = AssertionError('downstream MCP must not run when scope forbids service')
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='storage_list_buckets', arguments={}),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        err = body.get('error') or {}
        self.assertEqual(err.get('code'), -32603, body)
        self.assertEqual(err.get('message'), 'Forbidden')

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('apps.connector.mcp_views.requests.post')
    def test_route_that_appears_after_the_gate_is_not_forwarded(self, post, mint, _rev_ok):
        """The route is resolved once. A cache fill between the gate and the forward must not skip approval."""
        from apps.connector.mcp_views import _get_server

        post.side_effect = AssertionError('an ungated call must never reach the downstream service')
        route = {'service_id': 'storage', 'downstream_name': 'list_buckets'}
        state = {'armed': False, 'ensures': 0, 'lookups': 0}
        server = _get_server()

        def arm(*_args, **_kwargs):
            # The second call is the one made right before the gate, after argument preparation.
            state['ensures'] += 1
            state['armed'] = state['ensures'] >= 2

        def lookup(_tool_name):
            if not state['armed']:
                return None
            state['lookups'] += 1
            return None if state['lookups'] == 1 else route

        with patch.object(server, '_ensure_routes_for_export', side_effect=arm), \
                patch.object(server, '_lookup_route', side_effect=lookup):
            token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai storage')
            response = self.client.post(
                '/c/10/mcp',
                data=_rpc('tools/call', name='storage_list_buckets', arguments={}),
                content_type='application/json',
                **self._auth(token),
            )
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertEqual((body.get('error') or {}).get('message'), 'Unknown tool', body)
        post.assert_not_called()
        mint.assert_not_called()
        self.assertEqual(state['lookups'], 1, 'the route must be looked up once, not again at the forward')

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('apps.connector.mcp_views.requests.post')
    def test_forward_without_a_gate_decision_is_refused_and_mints_no_grant(self, post, mint, _rev_ok):
        from apps.connector.mcp_views import _get_server

        post.side_effect = AssertionError('downstream MCP must not run without a gate decision')
        route = {'service_id': 'storage', 'downstream_name': 'list_buckets'}
        server = _get_server()
        response = server._shellui_base_maybe_forward_tool_call(
            None, 1, {'name': 'storage_list_buckets', 'arguments': {}}, {'company_id': 10}, route=route
        )
        body = json.loads(response.content)
        self.assertEqual(body['error']['code'], -32603)
        self.assertEqual(body['error']['message'], 'Forbidden')
        mint.assert_not_called()

    @patch('apps.connector.mcp_views.requests.post')
    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    def test_gated_forward_carries_the_delegated_action_for_that_tool_only(self, mint, post, _rev_ok):
        from apps.connector.mcp_views import route_cache_key, tools_list_cache_key

        cache.set(
            tools_list_cache_key(10, 'https://storage.test/mcp'),
            [{'name': 'list_buckets', 'description': 'List', '_meta': {'method': 'get', 'path': '/buckets/'}}],
        )
        cache.set(
            route_cache_key(10, 'storage_list_buckets'),
            {'service_id': 'storage', 'downstream_name': 'list_buckets'},
        )
        ok = Mock()
        ok.status_code = 200
        ok.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'content': []}}
        post.return_value = ok
        token = _agent_token(secret=self.secret, issuer=self.issuer, scope='ai storage')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='storage_list_buckets', arguments={}),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(mint.call_args.kwargs.get('delegated_action'), 'list_buckets')
        post.assert_called_once()
        self.assertIs(post.call_args.kwargs.get('allow_redirects'), False)
        sent = {str(key).lower() for key in (post.call_args.kwargs.get('headers') or {})}
        self.assertNotIn('cookie', sent)

    def test_token_for_other_company_is_refused(self, _rev_ok):
        # aud names company 11 and matches the URL, but company_id is 10: refuse.
        token = _agent_token(secret=self.secret, issuer=self.issuer, resource='https://ai.test/c/11/mcp')
        response = self.client.post(
            '/c/11/mcp', data=_rpc('tools/list'), content_type='application/json', **self._auth(token)
        )
        self.assertEqual(response.status_code, 401)
        # A valid company 10 token on company 11's URL: refuse.
        token = _agent_token(secret=self.secret, issuer=self.issuer)
        response = self.client.post(
            '/c/11/mcp', data=_rpc('tools/list'), content_type='application/json', **self._auth(token)
        )
        self.assertEqual(response.status_code, 401)

    def test_audience_ignores_request_host(self, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer, resource='http://evil.test/c/10/mcp')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            HTTP_HOST='evil.test',
            **self._auth(token),
        )
        # Django refuses the unknown host (400); either way the token is never accepted.
        self.assertIn(response.status_code, (400, 401))

    def test_unauthenticated_points_to_company_metadata(self, _rev_ok):
        challenge = (
            'Bearer realm="mcp", '
            'resource_metadata="https://ai.test/.well-known/oauth-protected-resource/c/10/mcp", '
            'scope="mcp"'
        )
        posted = self.client.post('/c/10/mcp', data=_rpc('tools/list'), content_type='application/json')
        self.assertEqual(posted.status_code, 401)
        self.assertEqual(posted['WWW-Authenticate'], challenge)
        probed = self.client.get('/c/10/mcp')
        self.assertEqual(probed.status_code, 401)
        self.assertEqual(probed['WWW-Authenticate'], challenge)
        bad = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            HTTP_AUTHORIZATION='Bearer not-a-token',
            HTTP_ACCEPT=MCP_ACCEPT,
        )
        self.assertEqual(bad.status_code, 401)
        self.assertEqual(bad['WWW-Authenticate'], challenge)

    def test_company_metadata_uses_exact_resource(self, _rev_ok):
        paths = (
            '/.well-known/oauth-protected-resource/c/10/mcp',
            '/.well-known/oauth-protected-resource/c/10/mcp/',
            '/c/10/mcp/.well-known/oauth-protected-resource',
            '/c/10/mcp/.well-known/oauth-protected-resource/',
        )
        for path in paths:
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            body = response.json()
            self.assertEqual(body['resource'], 'https://ai.test/c/10/mcp', path)
            self.assertEqual(body['authorization_servers'], ['https://identity.test'], path)
            self.assertEqual(body['scopes_supported'], ['mcp'], path)
            self.assertEqual(body['bearer_methods_supported'], ['header'], path)
            self.assertNotIn('device_authorization_endpoint', body)

    @override_settings(IDENTITY_ISSUER='http://localhost:8001', IDENTITY_SERVICE_URL='http://identity:8000')
    def test_authorization_server_is_identity_issuer_not_internal_origin(self, _rev_ok):
        response = self.client.get('/.well-known/oauth-protected-resource/c/10/mcp')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['authorization_servers'], ['http://localhost:8001'])

    @override_settings(IDENTITY_ISSUER='', IDENTITY_SERVICE_URL='http://localhost:8001', AI_PUBLIC_URL='https://ai.test')
    def test_authorization_server_falls_back_to_service_url_not_gateway(self, _rev_ok):
        response = self.client.get('/.well-known/oauth-protected-resource/c/10/mcp')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['authorization_servers'], ['http://localhost:8001'])

    @override_settings(IDENTITY_ISSUER='', IDENTITY_SERVICE_URL='', AI_PUBLIC_URL='https://ai.test')
    def test_metadata_omits_gateway_when_issuer_unset(self, _rev_ok):
        response = self.client.get('/.well-known/oauth-protected-resource/c/10/mcp')
        self.assertEqual(response.status_code, 503)
        self.assertNotIn('https://ai.test', response.content.decode())

    def test_device_grant_token_calls_tool_like_oauth(self, _rev_ok):
        """Device-grant access tokens use the same claims as the authorization-code grant."""
        agent_id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        now = int(time.time())
        claims = {
            'token_type': 'access',
            'sub': f'agent:{agent_id}',
            'agent_id': agent_id,
            'company_id': 10,
            'company_name': 'Acme',
            'aud': AI_MCP,
            'iss': self.issuer,
            'iat': now,
            'exp': now + 900,
            'mcp_access': 'ask',
            'mcp_read': 'safe',
            'mcp_destructive': False,
            'scope': 'identity ai',
            'grant_version': 0,
            'jti': 'device-grant-jti',
        }
        token = jwt.encode(claims, self.secret, algorithm='HS256')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/call', name='ai_list_services', arguments={}),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200, response.content)
        body = response.json()
        self.assertNotIn('error', body)
        self.assertFalse((body.get('result') or {}).get('isError', False))

    def test_plain_mcp_has_no_default_company(self, _rev_ok):
        token = _agent_token(secret=self.secret, issuer=self.issuer, resource='https://ai.test/mcp')
        response = self.client.post('/mcp', data=_rpc('tools/list'), content_type='application/json', **self._auth(token))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()['error'], 'company_required')
        response = self.client.get('/.well-known/oauth-protected-resource')
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.json()['error'], 'company_required')

    def test_invalid_company_ids_are_404(self, _rev_ok):
        for path in (
            '/c/0/mcp',
            '/c/abc/mcp',
            '/c/-1/mcp',
            '/.well-known/oauth-protected-resource/c/0/mcp',
            '/c/0/mcp/.well-known/oauth-protected-resource',
        ):
            if 'well-known' in path:
                response = self.client.get(path)
            else:
                response = self.client.post(path, data=_rpc('tools/list'), content_type='application/json')
            self.assertEqual(response.status_code, 404, path)
            self.assertNotIn('WWW-Authenticate', response)

    def _delegated_fixed15(
        self,
        *,
        agent_id: str,
        company_id: int,
        global_company_id: str,
        grant_version: int,
        company_binding_version: int,
        global_agent_id: str,
        services_allowed: list[str],
        allow_destructive: bool = False,
    ) -> dict:
        return {
            'authorized': True,
            'active': True,
            'revoked': False,
            'paused': False,
            'agent_id': agent_id,
            'company_id': company_id,
            'global_agent_id': global_agent_id,
            'global_company_id': global_company_id,
            'grant_version': grant_version,
            'company_binding_version': company_binding_version,
            'access_mode': 'full',
            'read_level': 'safe',
            'allow_destructive': allow_destructive,
            'services_allowed': sorted(services_allowed),
            'revoked_at': None,
        }

    @patch('apps.connector.mcp_views.mint_downstream_access_token', return_value='downstream-token')
    @patch('apps.connector.mcp_identity._http_post')
    def test_delegated_tools_list_requires_live_authority_ok(self, post, _mint, _rev_ok):
        g_cid = '11111111-1111-4111-8111-111111111111'
        g_aid = '22222222-2222-4222-8222-222222222222'
        agent_uuid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'

        def side_effect(url, **kwargs):
            body = kwargs.get('json') or {}
            if str(url).rstrip('/').endswith('/mcp-agent-delegated-authority'):
                self.assertEqual(body.get('global_company_id'), g_cid)
                self.assertEqual(body.get('grant_version'), 1)
                resp = Mock()
                resp.status_code = 200
                resp.json.return_value = self._delegated_fixed15(
                    agent_id=agent_uuid,
                    company_id=10,
                    global_company_id=g_cid,
                    grant_version=1,
                    company_binding_version=1,
                    global_agent_id=g_aid,
                    services_allowed=['ai', 'storage'],
                )
                return resp
            resp = Mock()
            resp.status_code = 200
            resp.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}}
            return resp

        post.side_effect = side_effect
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            agent_id=agent_uuid,
            global_company_id=g_cid,
            grant_version=1,
            company_binding_version=1,
            global_agent_id=g_aid,
            mcp_destructive=False,
        )
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertTrue(any(
            str(c.args[0]).rstrip('/').endswith('/mcp-agent-delegated-authority') for c in post.call_args_list
        ))

    @patch('apps.connector.mcp_identity._http_post')
    def test_delegated_allow_destructive_mismatch_denied(self, post, _rev_ok):
        g_cid = '11111111-1111-4111-8111-111111111111'
        g_aid = '22222222-2222-4222-8222-222222222222'
        agent_uuid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'

        def side_effect(url, **kwargs):
            if str(url).rstrip('/').endswith('/mcp-agent-delegated-authority'):
                resp = Mock()
                resp.status_code = 200
                resp.json.return_value = self._delegated_fixed15(
                    agent_id=agent_uuid,
                    company_id=10,
                    global_company_id=g_cid,
                    grant_version=1,
                    company_binding_version=1,
                    global_agent_id=g_aid,
                    services_allowed=['ai', 'storage'],
                    allow_destructive=True,
                )
                return resp
            resp = Mock()
            resp.status_code = 200
            resp.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}}
            return resp

        post.side_effect = side_effect
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            agent_id=agent_uuid,
            global_company_id=g_cid,
            grant_version=1,
            company_binding_version=1,
            global_agent_id=g_aid,
            mcp_destructive=False,
        )
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'delegated_authority_forbidden')

    @patch('apps.connector.mcp_identity._http_post')
    def test_delegated_scope_mismatch_denied(self, post, _rev_ok):
        g_cid = '11111111-1111-4111-8111-111111111111'
        g_aid = '22222222-2222-4222-8222-222222222222'
        agent_uuid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'

        def side_effect(url, **kwargs):
            if str(url).rstrip('/').endswith('/mcp-agent-delegated-authority'):
                resp = Mock()
                resp.status_code = 200
                resp.json.return_value = self._delegated_fixed15(
                    agent_id=agent_uuid,
                    company_id=10,
                    global_company_id=g_cid,
                    grant_version=1,
                    company_binding_version=1,
                    global_agent_id=g_aid,
                    services_allowed=['ai'],
                )
                return resp
            resp = Mock()
            resp.status_code = 200
            resp.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}}
            return resp

        post.side_effect = side_effect
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            agent_id=agent_uuid,
            scope='ai storage',
            global_company_id=g_cid,
            grant_version=1,
            company_binding_version=1,
            global_agent_id=g_aid,
            mcp_destructive=False,
        )
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'delegated_authority_forbidden')

    @patch('apps.connector.mcp_identity._http_post')
    def test_delegated_grant_mismatch_denied(self, post, _rev_ok):
        g_cid = '11111111-1111-4111-8111-111111111111'
        g_aid = '22222222-2222-4222-8222-222222222222'
        agent_uuid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'

        def side_effect(url, **kwargs):
            if str(url).rstrip('/').endswith('/mcp-agent-delegated-authority'):
                resp = Mock()
                resp.status_code = 200
                resp.json.return_value = self._delegated_fixed15(
                    agent_id=agent_uuid,
                    company_id=10,
                    global_company_id=g_cid,
                    grant_version=2,
                    company_binding_version=1,
                    global_agent_id=g_aid,
                    services_allowed=['ai', 'storage'],
                )
                return resp
            resp = Mock()
            resp.status_code = 200
            resp.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}}
            return resp

        post.side_effect = side_effect
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            agent_id=agent_uuid,
            global_company_id=g_cid,
            grant_version=1,
            company_binding_version=1,
            global_agent_id=g_aid,
            mcp_destructive=False,
        )
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'delegated_authority_forbidden')

    @patch('apps.connector.mcp_identity._http_post')
    def test_delegated_global_agent_mismatch_denied(self, post, _rev_ok):
        g_cid = '11111111-1111-4111-8111-111111111111'
        g_aid_row = '22222222-2222-4222-8222-222222222222'
        g_aid_claim = '33333333-3333-4333-8333-333333333333'
        agent_uuid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'

        def side_effect(url, **kwargs):
            if str(url).rstrip('/').endswith('/mcp-agent-delegated-authority'):
                resp = Mock()
                resp.status_code = 200
                resp.json.return_value = self._delegated_fixed15(
                    agent_id=agent_uuid,
                    company_id=10,
                    global_company_id=g_cid,
                    grant_version=1,
                    company_binding_version=1,
                    global_agent_id=g_aid_row,
                    services_allowed=['ai', 'storage'],
                )
                return resp
            resp = Mock()
            resp.status_code = 200
            resp.json.return_value = {'jsonrpc': '2.0', 'id': 1, 'result': {'tools': []}}
            return resp

        post.side_effect = side_effect
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            agent_id=agent_uuid,
            global_company_id=g_cid,
            grant_version=1,
            company_binding_version=1,
            global_agent_id=g_aid_claim,
            mcp_destructive=False,
        )
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'delegated_authority_forbidden')

    def test_mcp_authority_delegated_without_binding_triple_rejected(self, _rev_ok):
        base = _agent_token(secret=self.secret, issuer=self.issuer, grant_version=1)
        claims = jwt.decode(
            base,
            self.secret,
            algorithms=['HS256'],
            audience=AI_MCP,
            options={'verify_aud': False},
        )
        claims['mcp_authority'] = 'delegated'
        token = jwt.encode(claims, self.secret, algorithm='HS256')
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'global_binding_invalid')

    def test_personal_partial_global_triplet_rejected(self, _rev_ok):
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            grant_version=1,
            company_binding_version=1,
        )
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'global_binding_invalid')

    def test_personal_cannot_present_global_company_without_pair(self, _rev_ok):
        token = _agent_token(
            secret=self.secret,
            issuer=self.issuer,
            global_company_id='11111111-1111-4111-8111-111111111111',
        )
        response = self.client.post(
            '/c/10/mcp',
            data=_rpc('tools/list'),
            content_type='application/json',
            **self._auth(token),
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json().get('error'), 'global_binding_invalid')


class PostDownstreamTests(SimpleTestCase):
    def test_cookie_is_dropped_and_redirect_is_refused(self):
        from shellui_django.mcp import post_downstream

        with patch('shellui_django.mcp.gateway.requests.post') as post:
            post.return_value.status_code = 200
            post_downstream(
                'https://storage.test/mcp',
                {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list'},
                'downstream-token',
                5,
                headers={'Cookie': 'session=secret', 'X-Request-Id': 'abc'},
            )
            sent = {str(key).lower(): value for key, value in post.call_args.kwargs['headers'].items()}
            self.assertNotIn('cookie', sent)
            self.assertEqual(sent['authorization'], 'Bearer downstream-token')
            self.assertEqual(sent['x-request-id'], 'abc')
            self.assertIs(post.call_args.kwargs.get('allow_redirects'), False)
            post.return_value.status_code = 302
            with self.assertRaises(requests.RequestException):
                post_downstream('https://storage.test/mcp', {}, 'downstream-token', 5)

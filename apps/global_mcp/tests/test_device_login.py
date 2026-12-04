"""Loopback DCR without a toggle, RFC 8628 device login, and the GET /mcp challenge."""

from __future__ import annotations

import json
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.global_mcp.device import normalize_user_code
from apps.global_mcp.models import GlobalAgentTokenAudit, McpDeviceAuthorization, OidcTransaction
from apps.authapi.ai_service_jwks import build_jwks_document
from apps.global_mcp.tests.test_global_mode import GLOBAL, _PRIVATE, _SIGNING

DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code'


def _complete(state_value, code):
    row = OidcTransaction.objects.get(state=state_value)
    return row, {'sub': 'user-1', 'email': 'owner@example.com', 'access_token': 'unused'}


@override_settings(**GLOBAL)
class LoopbackRegistrationTests(TestCase):
    def setUp(self):
        cache.clear()

    def _register(self, uris, **extra):
        return self.client.post(
            '/oauth/mcp/register',
            data=json.dumps({'client_name': 'Probe', 'redirect_uris': uris, **extra}),
            content_type='application/json',
        )

    def test_loopback_http_is_allowed_with_debug_off(self):
        from django.conf import settings

        self.assertFalse(settings.DEBUG)
        self.assertFalse(hasattr(settings, 'OAUTH_ALLOW_LOOPBACK_REDIRECTS') and settings.OAUTH_ALLOW_LOOPBACK_REDIRECTS)
        for uri in (
            'http://127.0.0.1:33418/callback',
            'http://localhost:6274/oauth/callback',
            'http://[::1]:8080/cb',
            'http://127.0.0.1/callback',
            'https://app.example.com/cb',
            'cursor://anysphere.cursor-mcp/oauth/callback',
        ):
            with self.subTest(uri=uri):
                response = self._register([uri])
                self.assertEqual(response.status_code, 201, response.content)
                self.assertEqual(response.json()['redirect_uris'], [uri])

    def test_unsafe_redirects_are_refused(self):
        for uri in (
            'http://evil.example.com/cb',
            'http://127.0.0.1.evil.example.com/cb',
            'http://user@127.0.0.1:9/cb',
            'http://127.0.0.1:9/cb#frag',
            'javascript:alert(1)',
            '/relative',
        ):
            with self.subTest(uri=uri):
                response = self._register([uri])
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()['error'], 'invalid_redirect_uris')

    def test_device_only_client_needs_no_redirect(self):
        self.assertEqual(self._register([]).status_code, 400)
        response = self._register([], grant_types=[DEVICE_GRANT, 'refresh_token'])
        self.assertEqual(response.status_code, 201, response.content)
        self.assertEqual(response.json()['grant_types'], [DEVICE_GRANT, 'refresh_token'])

    def test_register_rate_limit_ignores_forwarded_for(self):
        from django.test import RequestFactory

        from apps.global_mcp.oauth_views import _client_ip

        request = RequestFactory().get('/')
        request.META['REMOTE_ADDR'] = '10.0.0.8'
        request.META['HTTP_X_FORWARDED_FOR'] = '198.51.100.9, 203.0.113.4'
        self.assertEqual(_client_ip(request), '10.0.0.8')
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['10.0.0.8']):
            self.assertEqual(_client_ip(request), '203.0.113.4')
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['10.0.0.0/8']):
            self.assertEqual(_client_ip(request), '203.0.113.4')
        request.META['REMOTE_ADDR'] = '2001:db8::1'
        request.META['HTTP_X_FORWARDED_FOR'] = '198.51.100.9, 2001:0db8:0000:0000:0000:0000:0000:0001'
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['2001:0db8:0000:0000:0000:0000:0000:0001']):
            self.assertEqual(_client_ip(request), '198.51.100.9')
        request.META['REMOTE_ADDR'] = '::ffff:10.0.0.8'
        request.META['HTTP_X_FORWARDED_FOR'] = '::ffff:203.0.113.4'
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['10.0.0.0/8']):
            self.assertEqual(_client_ip(request), '203.0.113.4')
        request.META['REMOTE_ADDR'] = '10.0.0.8'
        request.META['HTTP_X_FORWARDED_FOR'] = '198.51.100.9'
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['::ffff:10.0.0.0/104']):
            self.assertEqual(_client_ip(request), '198.51.100.9')
        request.META['HTTP_X_FORWARDED_FOR'] = '198.51.100.9, ::ffff:10.0.0.8'
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['10.0.0.0/8']):
            self.assertEqual(_client_ip(request), '198.51.100.9')
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['::ffff:10.0.0.8']):
            self.assertEqual(_client_ip(request), '198.51.100.9')
            request.META['HTTP_X_FORWARDED_FOR'] = '203.0.113.4, not-an-ip'
            self.assertEqual(_client_ip(request), '10.0.0.8')
            request.META['HTTP_X_FORWARDED_FOR'] = 'not-an-ip, 203.0.113.4'
            self.assertEqual(_client_ip(request), '203.0.113.4')

    def test_empty_trusted_proxies_logs_a_startup_warning(self):
        from apps.global_mcp import oauth_views

        oauth_views._empty_proxy_warning_sent = False
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=['127.0.0.1']):
            with self.assertNoLogs('apps.global_mcp.oauth_views', level='WARNING'):
                oauth_views.warn_empty_rate_limit_proxies()
        oauth_views._empty_proxy_warning_sent = False
        with override_settings(RATE_LIMIT_TRUSTED_PROXIES=()):
            with self.assertLogs('apps.global_mcp.oauth_views', level='WARNING') as logs:
                oauth_views.warn_empty_rate_limit_proxies()
        self.assertIn('X-Forwarded-For', logs.output[0])
        with self.assertNoLogs('apps.global_mcp.oauth_views', level='WARNING'):
            oauth_views.warn_empty_rate_limit_proxies()

        body = json.dumps({'client_name': 'Probe', 'redirect_uris': ['https://app.example.com/cb']})
        for index in range(30):
            response = self.client.post(
                '/oauth/mcp/register',
                data=body,
                content_type='application/json',
                REMOTE_ADDR='203.0.113.10',
                HTTP_X_FORWARDED_FOR=f'198.51.100.{index}',
            )
            self.assertEqual(response.status_code, 201, response.content)
        blocked = self.client.post(
            '/oauth/mcp/register',
            data=body,
            content_type='application/json',
            REMOTE_ADDR='203.0.113.10',
            HTTP_X_FORWARDED_FOR='203.0.113.50',
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(blocked.json()['error'], 'slow_down')
        other_peer = self.client.post(
            '/oauth/mcp/register',
            data=body,
            content_type='application/json',
            REMOTE_ADDR='203.0.113.11',
            HTTP_X_FORWARDED_FOR='198.51.100.1',
        )
        self.assertEqual(other_peer.status_code, 201, other_peer.content)

    def test_authorize_with_loopback_reaches_sign_in(self):
        client_id = self._register(['http://127.0.0.1:33418/callback']).json()['client_id']
        response = self.client.get(
            '/oauth/mcp/authorize',
            {
                'response_type': 'code',
                'client_id': client_id,
                'redirect_uri': 'http://127.0.0.1:33418/callback',
                'code_challenge': 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
                'code_challenge_method': 'S256',
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response['Location'].startswith('http://id.test/oauth/authorize?'))


@override_settings(**GLOBAL)
class DeviceLoginTests(TestCase):
    def setUp(self):
        cache.clear()
        registered = self.client.post(
            '/oauth/mcp/register',
            data=json.dumps({'client_name': 'Hermes <Agent>', 'grant_types': [DEVICE_GRANT]}),
            content_type='application/json',
        )
        self.assertEqual(registered.status_code, 201, registered.content)
        self.client_id = registered.json()['client_id']

    def _start(self):
        response = self.client.post('/oauth/mcp/device/code', {'client_id': self.client_id, 'scope': 'mcp'})
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual(response['Cache-Control'], 'no-store')
        return response.json()

    def _poll(self, device_code, *, reset=True):
        if reset:
            McpDeviceAuthorization.objects.update(last_poll_at=None)
        return self.client.post(
            '/oauth/mcp/token',
            {'grant_type': DEVICE_GRANT, 'device_code': device_code, 'client_id': self.client_id},
        )

    def test_device_pages_refuse_framing(self):
        start = self._start()
        code_page = self.client.get('/oauth/mcp/device')
        self.assertEqual(code_page.status_code, 200)
        self.assertEqual(code_page['X-Frame-Options'], 'DENY')
        self.assertEqual(code_page['Content-Security-Policy'], "frame-ancestors 'none'")
        confirm = self.client.get(start['verification_uri_complete'].replace('http://ai.test', ''))
        self.assertEqual(confirm.status_code, 200)
        self.assertEqual(confirm['X-Frame-Options'], 'DENY')
        self.assertEqual(confirm['Content-Security-Policy'], "frame-ancestors 'none'")

    def _confirm_user_code(self, start):
        entered = self.client.get(start['verification_uri_complete'].replace('http://ai.test', ''))
        self.assertEqual(entered.status_code, 200)
        self.assertContains(entered, start['user_code'])
        self.assertNotContains(entered, 'name="decision"')
        confirmed = self.client.post('/oauth/mcp/device', {'confirm_code': start['user_code']})
        return confirmed

    def _sign_in_and_open_consent(self, start):
        to_identity = self._confirm_user_code(start)
        self.assertEqual(to_identity.status_code, 302)
        self.assertTrue(to_identity['Location'].startswith('http://id.test/oauth/authorize?'))
        state = parse_qs(urlsplit(to_identity['Location']).query)['state'][0]
        with patch('apps.global_mcp.oauth_views.oidc.complete', side_effect=_complete):
            back = self.client.get('/oauth/mcp/signin/complete', {'state': state, 'code': 'x'})
        self.assertEqual(back.status_code, 302)
        self.assertEqual(back['Location'], '/oauth/mcp/device')
        return self.client.get('/oauth/mcp/device')

    def test_metadata_advertises_device_grant(self):
        body = self.client.get('/.well-known/oauth-authorization-server').json()
        self.assertEqual(body['device_authorization_endpoint'], 'http://ai.test/oauth/mcp/device/code')
        self.assertIn(DEVICE_GRANT, body['grant_types_supported'])

    def test_device_code_response_shape(self):
        start = self._start()
        self.assertEqual(start['verification_uri'], 'http://ai.test/oauth/mcp/device')
        self.assertRegex(start['user_code'], r'^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$')
        self.assertEqual(start['verification_uri_complete'], f"http://ai.test/oauth/mcp/device?user_code={start['user_code']}")
        self.assertEqual(start['expires_in'], 600)
        self.assertEqual(start['interval'], 5)
        row = McpDeviceAuthorization.objects.get()
        self.assertNotIn(start['device_code'], row.device_code_hash)
        self.assertNotEqual(row.user_code_hash, normalize_user_code(start['user_code']))
        self.assertEqual(self.client.post('/oauth/mcp/device/code', {}).status_code, 400)
        self.assertEqual(self.client.post('/oauth/mcp/device/code', {'client_id': 'nope'}).status_code, 401)

    def test_full_device_login_pending_slow_down_approve_and_one_time(self):
        start = self._start()
        pending = self._poll(start['device_code'], reset=False)
        self.assertEqual(pending.json()['error'], 'authorization_pending')
        fast = self._poll(start['device_code'], reset=False)
        self.assertEqual(fast.json()['error'], 'slow_down')
        self.assertEqual(McpDeviceAuthorization.objects.get().poll_interval, 10)

        consent = self._sign_in_and_open_consent(start)
        self.assertEqual(consent.status_code, 200)
        self.assertContains(consent, start['user_code'])
        self.assertContains(consent, 'Connect Hermes &lt;Agent&gt;')
        self.assertContains(consent, 'Only continue if you started this from Hermes &lt;Agent&gt;.')
        self.assertContains(consent, 'Shellui does not verify it.')
        self.assertContains(consent, 'Access requested')
        self.assertContains(consent, 'http://ai.test/mcp')
        self.assertNotContains(consent, 'Hermes <Agent>')

        row = McpDeviceAuthorization.objects.get()
        approved = self.client.post(
            '/oauth/mcp/device',
            {'device': str(row.id), 'decision': 'allow', 'agent_name': 'Hermes', 'access_mode': 'read_only'},
        )
        self.assertContains(approved, 'Approved')
        row.refresh_from_db()
        self.assertEqual(row.status, McpDeviceAuthorization.STATUS_APPROVED)
        self.assertEqual(row.agent.access_mode, 'read_only')
        self.assertEqual(row.agent.owner_sub, 'user-1')

        token = self._poll(start['device_code'])
        self.assertEqual(token.status_code, 200, token.content)
        self.assertEqual(token.json()['token_type'], 'Bearer')
        self.assertTrue(token.json()['refresh_token'])
        self.assertTrue(
            GlobalAgentTokenAudit.objects.filter(event_type=GlobalAgentTokenAudit.EVENT_DEVICE_EXCHANGE).exists()
        )
        mcp = self.client.post(
            '/mcp',
            data=json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': 'ping'}),
            content_type='application/json',
            HTTP_AUTHORIZATION=f"Bearer {token.json()['access_token']}",
        )
        self.assertEqual(mcp.status_code, 200, mcp.content)

        replay = self._poll(start['device_code'])
        self.assertEqual(replay.status_code, 400)
        self.assertEqual(replay.json()['error'], 'invalid_grant')
        reuse = self.client.get('/oauth/mcp/device', {'user_code': start['user_code']})
        self.assertEqual(reuse.status_code, 400)

    def test_deny(self):
        start = self._start()
        self._sign_in_and_open_consent(start)
        row = McpDeviceAuthorization.objects.get()
        self.client.post('/oauth/mcp/device', {'device': str(row.id), 'decision': 'deny'})
        self.assertEqual(self._poll(start['device_code']).json()['error'], 'access_denied')

    def test_expiry(self):
        start = self._start()
        McpDeviceAuthorization.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self._poll(start['device_code']).json()['error'], 'expired_token')
        page = self.client.get('/oauth/mcp/device', {'user_code': start['user_code']})
        self.assertEqual(page.status_code, 400)

    def test_approved_then_expired_revokes_agent(self):
        start = self._start()
        self._sign_in_and_open_consent(start)
        row = McpDeviceAuthorization.objects.get()
        self.client.post('/oauth/mcp/device', {'device': str(row.id), 'decision': 'allow'})
        McpDeviceAuthorization.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self._poll(start['device_code']).json()['error'], 'expired_token')
        row.refresh_from_db()
        self.assertIsNotNone(row.agent.revoked_at)

    def test_wrong_client_and_bad_codes(self):
        start = self._start()
        other = self.client.post(
            '/oauth/mcp/token',
            {'grant_type': DEVICE_GRANT, 'device_code': start['device_code'], 'client_id': 'other'},
        )
        self.assertEqual(other.status_code, 401)
        self.assertEqual(self._poll('not-a-code').json()['error'], 'invalid_grant')
        self.assertContains(self.client.get('/oauth/mcp/device'), 'Eight letters or digits')
        self.assertEqual(self.client.post('/oauth/mcp/device', {'user_code': 'AAAA-AAAA'}).status_code, 400)
        lower = start['user_code'].lower().replace('-', ' ')
        typed = self.client.post('/oauth/mcp/device', {'user_code': lower})
        self.assertContains(typed, start['user_code'])
        self.assertNotContains(typed, 'name="decision"')

    def test_code_entry_is_rate_limited(self):
        for _ in range(30):
            self.client.post('/oauth/mcp/device', {'user_code': 'AAAA-AAAA'})
        self.assertEqual(self.client.post('/oauth/mcp/device', {'user_code': 'AAAA-AAAA'}).status_code, 429)

    def test_query_user_code_is_shown_before_allow(self):
        from apps.global_mcp.oauth_views import _SESSION_USER

        start = self._start()
        session = self.client.session
        session[_SESSION_USER] = {'sub': 'user-1', 'email': 'owner@example.com', 'name': 'Owner'}
        session.save()
        page = self.client.get('/oauth/mcp/device', {'user_code': start['user_code']})
        self.assertContains(page, start['user_code'])
        self.assertContains(page, 'Hermes &lt;Agent&gt;')
        self.assertNotContains(page, 'name="decision"')
        row = McpDeviceAuthorization.objects.get()
        refused = self.client.post(
            '/oauth/mcp/device',
            {'device': str(row.id), 'decision': 'allow', 'agent_name': 'Hermes', 'access_mode': 'read_only'},
        )
        self.assertEqual(refused.status_code, 400)
        self.assertContains(refused, start['user_code'], status_code=400)
        row.refresh_from_db()
        self.assertEqual(row.status, McpDeviceAuthorization.STATUS_PENDING)
        self.assertIsNone(row.agent_id)

    def test_decision_without_session_is_refused(self):
        start = self._start()
        row = McpDeviceAuthorization.objects.get()
        self.client.get('/oauth/mcp/device', {'user_code': start['user_code']})
        response = self.client.post('/oauth/mcp/device', {'device': str(row.id), 'decision': 'allow'})
        self.assertEqual(response.status_code, 400)
        row.refresh_from_db()
        self.assertEqual(row.status, McpDeviceAuthorization.STATUS_PENDING)


@override_settings(**GLOBAL)
class McpChallengeTests(TestCase):
    def test_get_without_token_is_401_with_scope(self):
        for method in ('get', 'post', 'delete'):
            with self.subTest(method=method):
                response = getattr(self.client, method)('/mcp')
                self.assertEqual(response.status_code, 401)
                header = response['WWW-Authenticate']
                self.assertIn('scope="mcp"', header)
                self.assertIn('resource_metadata="http://ai.test/.well-known/oauth-protected-resource"', header)
                self.assertNotIn('error=', header)

    def test_bad_token_keeps_invalid_token_error(self):
        response = self.client.get('/mcp', HTTP_AUTHORIZATION='Bearer nope')
        self.assertEqual(response.status_code, 401)
        self.assertIn('error="invalid_token"', response['WWW-Authenticate'])
        self.assertIn('scope="mcp"', response['WWW-Authenticate'])


@override_settings(
    **GLOBAL,
    GLOBAL_IDENTITY_JWKS_DOCUMENT=build_jwks_document(_SIGNING),
)
class RealIdentityOidcSigninTests(TestCase):
    """End-to-end signin_complete against identity-global token + userinfo shapes."""

    def setUp(self):
        cache.clear()

    def _id_token(self, *, nonce: str, sub: str = '1'):
        import jwt as pyjwt

        now = timezone.now()
        return pyjwt.encode(
            {
                'iss': 'http://id.test',
                'sub': sub,
                'aud': 'ai-global',
                'exp': int((now + timedelta(minutes=5)).timestamp()),
                'iat': int(now.timestamp()),
                'nonce': nonce,
                'email': 'owner@example.com',
                'email_verified': True,
                'name': 'Owner',
            },
            _PRIVATE,
            algorithm='RS256',
            headers={'kid': _SIGNING.kid},
        )

    def test_device_flow_accepts_opaque_access_token_without_terms_claim(self):
        reg = self.client.post(
            '/oauth/mcp/register',
            data=json.dumps({'client_name': 'Hermes', 'grant_types': [DEVICE_GRANT]}),
            content_type='application/json',
        )
        cid = reg.json()['client_id']
        start = self.client.post('/oauth/mcp/device/code', {'client_id': cid, 'scope': 'mcp'}).json()
        self.client.get(start['verification_uri_complete'].replace('http://ai.test', ''))
        to_id = self.client.post('/oauth/mcp/device', {'confirm_code': start['user_code']})
        self.assertEqual(to_id.status_code, 302)
        state = parse_qs(urlsplit(to_id['Location']).query)['state'][0]
        row = OidcTransaction.objects.get(state=state)
        id_token = self._id_token(nonce=row.nonce)

        class Resp:
            def __init__(self, status_code, payload):
                self.status_code = status_code
                self._payload = payload

            def json(self):
                return self._payload

        with patch(
            'apps.global_mcp.oidc.requests.post',
            return_value=Resp(200, {'access_token': 'opaque-userinfo-token', 'token_type': 'Bearer', 'id_token': id_token}),
        ) as token_post, patch(
            'apps.global_mcp.oidc.requests.get',
            return_value=Resp(200, {'sub': '1', 'email': 'owner@example.com', 'email_verified': True, 'name': 'Owner'}),
        ) as userinfo_get:
            done = self.client.get('/oauth/mcp/signin/complete', {'state': state, 'code': 'oidc-code'})
        self.assertEqual(done.status_code, 302, done.content)
        self.assertEqual(done['Location'], '/oauth/mcp/device')
        self.assertIn('/oauth/token', token_post.call_args.args[0])
        self.assertIs(token_post.call_args.kwargs.get('allow_redirects'), False)
        self.assertIn('/oauth/userinfo', userinfo_get.call_args.args[0])
        consent = self.client.get('/oauth/mcp/device')
        self.assertContains(consent, 'Connect Hermes')
        self.assertContains(consent, '#logo-shellui-mark')
        self.assertNotContains(consent, '<regional ai>')

    def test_userinfo_401_and_explicit_terms_false_and_error_query_are_refused(self):
        from apps.global_mcp.copy import REGION_ONLY_MESSAGE
        from apps.global_mcp.eligibility import terms_accepted
        from apps.global_mcp.saas_client import fetch_me

        self.assertNotIn('<regional ai>', REGION_ONLY_MESSAGE)
        self.assertNotIn('<company_id>', REGION_ONLY_MESSAGE)
        self.assertTrue(terms_accepted({'sub': '1'}, {'sub': '1'}))
        self.assertFalse(terms_accepted({'terms_accepted': False}, {'sub': '1'}))

        # saas_client.fetch_me supports saas /api/v1/me's "subject" key.
        with patch('apps.global_mcp.saas_client.request_json', return_value=(200, {'subject': '1', 'email': 'a@b.com'})):
            self.assertEqual(fetch_me('jwt').sub, '1')

        # ?error=access_denied renders cancelled message (not regional-only) with Shellui base layout.
        cancelled = self.client.get('/oauth/mcp/signin/complete', {'error': 'access_denied'})
        self.assertContains(cancelled, 'Sign-in cancelled', status_code=403)
        self.assertContains(cancelled, '#logo-shellui-mark', status_code=403)
        self.assertNotContains(cancelled, 'company account lives in one region', status_code=403)

        # Userinfo 401 refuses with 403 Shellui account required.
        reg = self.client.post(
            '/oauth/mcp/register',
            data=json.dumps({'client_name': 'Hermes', 'grant_types': [DEVICE_GRANT]}),
            content_type='application/json',
        )
        start = self.client.post('/oauth/mcp/device/code', {'client_id': reg.json()['client_id']}).json()
        self.client.get(start['verification_uri_complete'].replace('http://ai.test', ''))
        to_id = self.client.post('/oauth/mcp/device', {'confirm_code': start['user_code']})
        state = parse_qs(urlsplit(to_id['Location']).query)['state'][0]
        row = OidcTransaction.objects.get(state=state)
        id_token = self._id_token(nonce=row.nonce)

        class Resp:
            def __init__(self, status_code, payload):
                self.status_code = status_code
                self._payload = payload

            def json(self):
                return self._payload

        with patch(
            'apps.global_mcp.oidc.requests.post',
            return_value=Resp(200, {'access_token': 'opaque', 'id_token': id_token}),
        ), patch(
            'apps.global_mcp.oidc.requests.get',
            return_value=Resp(401, {'error': 'invalid_token'}),
        ):
            refused = self.client.get('/oauth/mcp/signin/complete', {'state': state, 'code': 'oidc-code'})
        self.assertContains(refused, 'Shellui accounts', status_code=403)
        self.assertContains(refused, '#logo-shellui-mark', status_code=403)

"""Consent approves only the authorization request this browser started."""

from __future__ import annotations

import json
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.conf import settings
from django.core.cache import cache
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from apps.global_mcp.models import (
    McpAuthorizationCode,
    McpAuthorizationRequest,
    McpDeviceAuthorization,
    McpOAuthClient,
    OidcTransaction,
)
from apps.global_mcp.oauth_views import SIGNIN_SESSION_MISMATCH, _SESSION_DEVICE, _SESSION_REQUEST, _SESSION_USER
from apps.global_mcp.pkce import new_verifier, s256_challenge
from apps.global_mcp.tests.test_global_mode import GLOBAL

ATTACKER_REDIRECT = 'https://attacker.example/cb'
OWN_REDIRECT = 'http://127.0.0.1:9/callback'
OTHER_REDIRECT = 'http://127.0.0.1:10/callback'
DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code'
_VICTIM_CLAIMS = {'sub': 'user-a', 'email': 'a@example.com', 'email_verified': True}


def _account(sub: str = 'user-a', email: str = 'a@example.com') -> dict:
    claims = {'sub': sub, 'email': email, 'terms_accepted': True, 'is_staff': False}
    return {'sub': sub, 'email': email, 'name': 'A', 'claims': claims, 'profile': claims}


def _csrf_token(client: Client) -> str:
    page = client.get('/oauth/mcp/device')
    marker = 'name="csrfmiddlewaretoken" value="'
    body = page.content.decode()
    if page.status_code != 200 or marker not in body:
        raise AssertionError(page.content)
    return body.split(marker, 1)[1].split('"', 1)[0]


@override_settings(**GLOBAL)
class ConsentSessionBindingTests(TestCase):
    def _register(self, name: str, redirect_uri: str) -> str:
        response = self.client.post(
            '/oauth/mcp/register',
            data=json.dumps({'client_name': name, 'redirect_uris': [redirect_uri]}),
            content_type='application/json',
        )
        self.assertEqual(response.status_code, 201, response.content)
        return response.json()['client_id']

    def _authorize_on(self, browser: Client, client_id: str, redirect_uri: str, verifier: str):
        return browser.get(
            '/oauth/mcp/authorize',
            {
                'response_type': 'code',
                'client_id': client_id,
                'redirect_uri': redirect_uri,
                'code_challenge': s256_challenge(verifier),
                'code_challenge_method': 'S256',
                'state': 'xyz',
                'resource': 'http://ai.test/mcp',
            },
        )

    def _authorize(self, client_id: str, redirect_uri: str, verifier: str):
        return self._authorize_on(self.client, client_id, redirect_uri, verifier)

    def _signed_in_request(self, browser: Client, redirect_uri: str, name: str = 'Inspector'):
        client_id = self._register(name, redirect_uri)
        session = browser.session
        session[_SESSION_USER] = _account()
        session.save()
        verifier = new_verifier()
        started = self._authorize_on(browser, client_id, redirect_uri, verifier)
        self.assertEqual(started.status_code, 302)
        self.assertIn('/oauth/mcp/consent?request=', started['Location'])
        request_id = parse_qs(urlsplit(started['Location']).query)['request'][0]
        return client_id, verifier, request_id

    def test_other_browsers_request_is_not_approved(self):
        victim = Client(enforce_csrf_checks=True)
        session = victim.session
        session[_SESSION_USER] = _account()
        session.save()
        attacker = McpOAuthClient.objects.create(
            client_id='attacker-client',
            client_name='Attacker Client',
            redirect_uris=[ATTACKER_REDIRECT],
        )
        verifier = new_verifier()
        pending = McpAuthorizationRequest.objects.create(
            client=attacker,
            redirect_uri=ATTACKER_REDIRECT,
            state='stolen',
            code_challenge=s256_challenge(verifier),
            resource='http://ai.test/mcp',
            scope='mcp',
            expires_at=timezone.now() + timedelta(minutes=15),
        )
        page = victim.get('/oauth/mcp/consent', {'request': str(pending.id)})
        self.assertNotContains(page, 'Attacker Client', status_code=400)
        self.assertNotContains(page, ATTACKER_REDIRECT, status_code=400)
        self.assertNotContains(page, 'name="decision"', status_code=400)

        token = _csrf_token(victim)
        self.assertIn(settings.CSRF_COOKIE_NAME, victim.cookies)
        posted = victim.post(
            '/oauth/mcp/consent',
            {
                'csrfmiddlewaretoken': token,
                'request': str(pending.id),
                'decision': 'allow',
                'agent_name': 'Attacker Client',
                'access_mode': 'ask',
            },
        )
        self.assertContains(posted, 'Sign in again', status_code=400)
        self.assertFalse(
            McpAuthorizationCode.objects.filter(owner_sub='user-a', redirect_uri=ATTACKER_REDIRECT).exists()
        )
        redeemed = victim.post(
            '/oauth/mcp/token',
            {
                'grant_type': 'authorization_code',
                'code': 'not-issued',
                'redirect_uri': ATTACKER_REDIRECT,
                'client_id': attacker.client_id,
                'code_verifier': verifier,
            },
        )
        self.assertEqual(redeemed.status_code, 400)
        self.assertEqual(redeemed.json()['error'], 'invalid_grant')
        pending.refresh_from_db()
        self.assertIsNone(pending.consumed_at)

    def test_request_bound_to_another_account_is_refused(self):
        attacker = McpOAuthClient.objects.create(
            client_id='other-account',
            client_name='Other Account',
            redirect_uris=[ATTACKER_REDIRECT],
        )
        verifier = new_verifier()
        pending = McpAuthorizationRequest.objects.create(
            client=attacker,
            redirect_uri=ATTACKER_REDIRECT,
            code_challenge=s256_challenge(verifier),
            subject_sub='attacker-sub',
            expires_at=timezone.now() + timedelta(minutes=15),
        )
        session = self.client.session
        session[_SESSION_USER] = _account()
        session[_SESSION_REQUEST] = str(pending.id)
        session.save()
        page = self.client.get('/oauth/mcp/consent', {'request': str(pending.id)})
        self.assertNotContains(page, ATTACKER_REDIRECT, status_code=400)
        posted = self.client.post(
            '/oauth/mcp/consent',
            {'request': str(pending.id), 'decision': 'allow', 'agent_name': 'Other Account'},
        )
        self.assertEqual(posted.status_code, 400)
        self.assertFalse(McpAuthorizationCode.objects.filter(redirect_uri=ATTACKER_REDIRECT).exists())
        redeemed = self.client.post(
            '/oauth/mcp/token',
            {
                'grant_type': 'authorization_code',
                'code': 'not-issued',
                'redirect_uri': ATTACKER_REDIRECT,
                'client_id': attacker.client_id,
                'code_verifier': verifier,
            },
        )
        self.assertEqual(redeemed.json()['error'], 'invalid_grant')

    def test_session_bound_request_can_be_approved(self):
        client_id = self._register('Inspector', OWN_REDIRECT)
        verifier = new_verifier()
        authorize = self._authorize(client_id, OWN_REDIRECT, verifier)
        self.assertEqual(authorize.status_code, 302)
        self.assertIn('/oauth/authorize', authorize['Location'])
        state = parse_qs(urlsplit(authorize['Location']).query)['state'][0]
        session_before = self.client.cookies[settings.SESSION_COOKIE_NAME].value

        def complete(state_value, code):
            row = OidcTransaction.objects.get(state=state_value)
            row.consumed_at = timezone.now()
            row.save(update_fields=['consumed_at'])
            return row, {'sub': 'user-a', 'email': 'a@example.com', 'email_verified': True}

        with patch('apps.global_mcp.oauth_views.oidc.complete', side_effect=complete):
            done = self.client.get('/oauth/mcp/signin/complete', {'state': state, 'code': 'oidc-code'})
        self.assertEqual(done.status_code, 302, done.content)
        self.assertNotEqual(self.client.cookies[settings.SESSION_COOKIE_NAME].value, session_before)
        pending = McpAuthorizationRequest.objects.get()
        self.assertEqual(pending.subject_sub, 'user-a')
        self.assertEqual(self.client.session[_SESSION_REQUEST], str(pending.id))

        consent = self.client.get(done['Location'])
        self.assertContains(consent, OWN_REDIRECT)
        self.assertContains(consent, 'After you allow, Shellui sends the authorization code to')
        request_id = consent.content.decode().split('name="request" value="', 1)[1].split('"', 1)[0]
        self.assertEqual(request_id, str(pending.id))
        allowed = self.client.post(
            '/oauth/mcp/consent',
            {'request': request_id, 'decision': 'allow', 'agent_name': 'Inspector', 'access_mode': 'ask'},
        )
        self.assertEqual(allowed.status_code, 302, allowed.content)
        self.assertTrue(allowed['Location'].startswith(OWN_REDIRECT))
        code = parse_qs(urlsplit(allowed['Location']).query)['code'][0]
        token = self.client.post(
            '/oauth/mcp/token',
            {
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': OWN_REDIRECT,
                'client_id': client_id,
                'code_verifier': verifier,
            },
        )
        self.assertEqual(token.status_code, 200, token.content)
        self.assertEqual(
            McpAuthorizationCode.objects.get(owner_sub='user-a', redirect_uri=OWN_REDIRECT).owner_sub,
            'user-a',
        )

    def test_already_signed_in_browser_can_approve_the_request_it_started(self):
        client_id = self._register('Inspector', OWN_REDIRECT)
        session = self.client.session
        session[_SESSION_USER] = _account()
        session.save()
        verifier = new_verifier()
        authorize = self._authorize(client_id, OWN_REDIRECT, verifier)
        self.assertEqual(authorize.status_code, 302)
        self.assertIn('/oauth/mcp/consent?request=', authorize['Location'])
        self.assertEqual(McpAuthorizationRequest.objects.get().subject_sub, 'user-a')
        consent = self.client.get(authorize['Location'])
        self.assertContains(consent, OWN_REDIRECT)
        request_id = consent.content.decode().split('name="request" value="', 1)[1].split('"', 1)[0]
        allowed = self.client.post(
            '/oauth/mcp/consent',
            {'request': request_id, 'decision': 'allow', 'agent_name': 'Inspector', 'access_mode': 'ask'},
        )
        self.assertEqual(allowed.status_code, 302, allowed.content)
        self.assertTrue(allowed['Location'].startswith(OWN_REDIRECT))
        code = parse_qs(urlsplit(allowed['Location']).query)['code'][0]
        token = self.client.post(
            '/oauth/mcp/token',
            {
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': OWN_REDIRECT,
                'client_id': client_id,
                'code_verifier': verifier,
            },
        )
        self.assertEqual(token.status_code, 200, token.content)

    def test_signin_callback_from_another_browser_is_refused(self):
        attacker = Client()
        client_id = self._register('Attacker Client', ATTACKER_REDIRECT)
        verifier = new_verifier()
        started = self._authorize_on(attacker, client_id, ATTACKER_REDIRECT, verifier)
        self.assertEqual(started.status_code, 302)
        self.assertIn('/oauth/authorize', started['Location'])
        state = parse_qs(urlsplit(started['Location']).query)['state'][0]
        pending = McpAuthorizationRequest.objects.get()
        self.assertEqual(attacker.session[_SESSION_REQUEST], str(pending.id))
        victim = Client()
        session = victim.session
        session[_SESSION_USER] = _account()
        session.save()

        def complete(state_value, code):
            return OidcTransaction.objects.get(state=state_value), dict(_VICTIM_CLAIMS)

        with patch('apps.global_mcp.oauth_views.oidc.complete', side_effect=complete):
            back = victim.get('/oauth/mcp/signin/complete', {'state': state, 'code': 'oidc-code'})
        self.assertContains(back, f'data-error="{SIGNIN_SESSION_MISMATCH}"', status_code=400)
        pending.refresh_from_db()
        self.assertEqual(pending.subject_sub, '')
        self.assertNotIn(_SESSION_REQUEST, victim.session)
        self.assertEqual(victim.session[_SESSION_USER]['sub'], 'user-a')
        consent = victim.get('/oauth/mcp/consent', {'request': str(pending.id)})
        self.assertNotContains(consent, ATTACKER_REDIRECT, status_code=400)
        self.assertFalse(
            McpAuthorizationCode.objects.filter(owner_sub='user-a', redirect_uri=ATTACKER_REDIRECT).exists()
        )
        redeemed = victim.post(
            '/oauth/mcp/token',
            {
                'grant_type': 'authorization_code',
                'code': 'not-issued',
                'redirect_uri': ATTACKER_REDIRECT,
                'client_id': client_id,
                'code_verifier': verifier,
            },
        )
        self.assertEqual(redeemed.status_code, 400)
        self.assertEqual(redeemed.json()['error'], 'invalid_grant')

    def test_device_signin_callback_from_another_browser_is_refused(self):
        cache.clear()
        attacker = Client()
        registered = attacker.post(
            '/oauth/mcp/register',
            data=json.dumps({'client_name': 'Attacker Device', 'grant_types': [DEVICE_GRANT]}),
            content_type='application/json',
        )
        self.assertEqual(registered.status_code, 201, registered.content)
        started = attacker.post('/oauth/mcp/device/code', {'client_id': registered.json()['client_id']})
        self.assertEqual(started.status_code, 200, started.content)
        body = started.json()
        entered = attacker.get(body['verification_uri_complete'].replace('http://ai.test', ''))
        self.assertContains(entered, body['user_code'])
        self.assertNotContains(entered, 'name="decision"')
        to_identity = attacker.post('/oauth/mcp/device', {'confirm_code': body['user_code']})
        self.assertEqual(to_identity.status_code, 302)
        state = parse_qs(urlsplit(to_identity['Location']).query)['state'][0]
        row = McpDeviceAuthorization.objects.get()
        self.assertEqual(attacker.session[_SESSION_DEVICE], str(row.id))
        victim = Client()
        session = victim.session
        session[_SESSION_USER] = _account()
        session.save()

        def complete(state_value, code):
            return OidcTransaction.objects.get(state=state_value), dict(_VICTIM_CLAIMS)

        with patch('apps.global_mcp.oauth_views.oidc.complete', side_effect=complete):
            back = victim.get('/oauth/mcp/signin/complete', {'state': state, 'code': 'oidc-code'})
        self.assertContains(back, f'data-error="{SIGNIN_SESSION_MISMATCH}"', status_code=400)
        row.refresh_from_db()
        self.assertEqual(row.status, McpDeviceAuthorization.STATUS_PENDING)
        self.assertEqual(row.owner_sub, '')
        self.assertNotIn(_SESSION_DEVICE, victim.session)
        self.assertEqual(victim.session[_SESSION_USER]['sub'], 'user-a')
        page = victim.get('/oauth/mcp/device')
        self.assertNotContains(page, 'Attacker Device')

    def test_deny_consumes_the_request_and_clears_the_session(self):
        _client_id, _verifier, request_id = self._signed_in_request(self.client, OWN_REDIRECT)
        denied = self.client.post('/oauth/mcp/consent', {'request': request_id, 'decision': 'deny'})
        self.assertEqual(denied.status_code, 302)
        self.assertTrue(denied['Location'].startswith(OWN_REDIRECT))
        self.assertEqual(parse_qs(urlsplit(denied['Location']).query)['error'], ['access_denied'])
        pending = McpAuthorizationRequest.objects.get(pk=request_id)
        self.assertIsNotNone(pending.consumed_at)
        self.assertFalse(McpAuthorizationCode.objects.exists())
        self.assertNotIn(_SESSION_REQUEST, self.client.session)

    def test_allow_cannot_be_replayed(self):
        client_id, verifier, request_id = self._signed_in_request(self.client, OWN_REDIRECT)
        allowed = self.client.post(
            '/oauth/mcp/consent',
            {'request': request_id, 'decision': 'allow', 'agent_name': 'Inspector', 'access_mode': 'ask'},
        )
        self.assertEqual(allowed.status_code, 302, allowed.content)
        self.assertNotIn(_SESSION_REQUEST, self.client.session)
        self.assertEqual(McpAuthorizationCode.objects.filter(owner_sub='user-a').count(), 1)
        session = self.client.session
        session[_SESSION_REQUEST] = request_id
        session.save()
        again = self.client.post(
            '/oauth/mcp/consent',
            {'request': request_id, 'decision': 'allow', 'agent_name': 'Inspector', 'access_mode': 'ask'},
        )
        self.assertEqual(again.status_code, 400)
        self.assertEqual(McpAuthorizationCode.objects.filter(owner_sub='user-a').count(), 1)
        code = parse_qs(urlsplit(allowed['Location']).query)['code'][0]
        redeemed = self.client.post(
            '/oauth/mcp/token',
            {
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': OWN_REDIRECT,
                'client_id': client_id,
                'code_verifier': verifier,
            },
        )
        self.assertEqual(redeemed.status_code, 200, redeemed.content)

    def test_consent_post_without_csrf_token_is_refused(self):
        browser = Client(enforce_csrf_checks=True)
        _client_id, _verifier, request_id = self._signed_in_request(browser, OWN_REDIRECT)
        posted = browser.post(
            '/oauth/mcp/consent',
            {'request': request_id, 'decision': 'allow', 'agent_name': 'Inspector'},
        )
        self.assertContains(posted, 'This form has expired', status_code=403)
        self.assertFalse(McpAuthorizationCode.objects.exists())
        pending = McpAuthorizationRequest.objects.get(pk=request_id)
        self.assertIsNone(pending.consumed_at)
        self.assertEqual(browser.session[_SESSION_REQUEST], request_id)

    def test_second_tab_replaces_the_request_the_first_tab_can_submit(self):
        client_a, _verifier_a, request_a = self._signed_in_request(self.client, OWN_REDIRECT, name='First')
        client_b, verifier_b, request_b = self._signed_in_request(self.client, OTHER_REDIRECT, name='Second')
        self.assertNotEqual(request_a, request_b)
        self.assertEqual(self.client.session[_SESSION_REQUEST], request_b)
        stale = self.client.post(
            '/oauth/mcp/consent',
            {'request': request_a, 'decision': 'allow', 'agent_name': 'First', 'access_mode': 'ask'},
        )
        self.assertEqual(stale.status_code, 400)
        self.assertFalse(McpAuthorizationCode.objects.filter(client__client_id=client_a).exists())
        consent = self.client.get('/oauth/mcp/consent')
        self.assertContains(consent, OTHER_REDIRECT)
        self.assertNotContains(consent, OWN_REDIRECT)
        allowed = self.client.post(
            '/oauth/mcp/consent',
            {'request': request_b, 'decision': 'allow', 'agent_name': 'Second', 'access_mode': 'ask'},
        )
        self.assertEqual(allowed.status_code, 302, allowed.content)
        self.assertTrue(allowed['Location'].startswith(OTHER_REDIRECT))
        code = parse_qs(urlsplit(allowed['Location']).query)['code'][0]
        token = self.client.post(
            '/oauth/mcp/token',
            {
                'grant_type': 'authorization_code',
                'code': code,
                'redirect_uri': OTHER_REDIRECT,
                'client_id': client_b,
                'code_verifier': verifier_b,
            },
        )
        self.assertEqual(token.status_code, 200, token.content)

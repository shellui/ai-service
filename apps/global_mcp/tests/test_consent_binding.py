"""Consent approves only the authorization request this browser started."""

from __future__ import annotations

import json
from datetime import timedelta
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from django.conf import settings
from django.test import Client, TestCase, override_settings
from django.utils import timezone

from apps.global_mcp.models import McpAuthorizationCode, McpAuthorizationRequest, McpOAuthClient, OidcTransaction
from apps.global_mcp.oauth_views import _SESSION_REQUEST, _SESSION_USER
from apps.global_mcp.pkce import new_verifier, s256_challenge
from apps.global_mcp.tests.test_global_mode import GLOBAL

ATTACKER_REDIRECT = 'https://attacker.example/cb'
OWN_REDIRECT = 'http://127.0.0.1:9/callback'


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

    def _authorize(self, client_id: str, redirect_uri: str, verifier: str):
        return self.client.get(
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

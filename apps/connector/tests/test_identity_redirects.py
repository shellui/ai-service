"""Identity HTTP calls do not follow redirects."""

from unittest.mock import patch

import requests
from django.test import SimpleTestCase

from apps.connector.mcp_approvals import _identity_post


class IdentityRedirectTests(SimpleTestCase):
    def test_identity_post_rejects_a_redirect(self):
        with patch('apps.connector.mcp_approvals.requests.post') as post:
            post.return_value.status_code = 302
            with self.assertRaises(requests.RequestException):
                _identity_post('https://identity.test/api/v1/mcp/internal/approvals', json={}, timeout=5)
        self.assertIs(post.call_args.kwargs.get('allow_redirects'), False)

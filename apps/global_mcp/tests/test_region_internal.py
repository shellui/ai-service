"""GLOBAL_REGION_INTERNAL_URLS matches a normalized public origin."""

from django.test import SimpleTestCase, override_settings

from apps.global_mcp.resources import region_internal
from config.settings import normalize_origin


class RegionInternalTests(SimpleTestCase):
    def test_normalize_origin_drops_case_dot_and_default_port(self):
        self.assertEqual(normalize_origin('https://ID.EU.shellui.com.'), 'https://id.eu.shellui.com')
        self.assertEqual(normalize_origin('https://ID.EU.shellui.com:443/oauth'), 'https://id.eu.shellui.com')
        self.assertEqual(normalize_origin('http://Identity.Example:80'), 'http://identity.example')
        self.assertEqual(normalize_origin('https://id.eu.shellui.com:8443'), 'https://id.eu.shellui.com:8443')

    def test_lookup_uses_the_normalized_public_origin(self):
        mapping = {'https://ID.EU.shellui.com.': 'http://identity-eu:8000'}
        with override_settings(GLOBAL_REGION_INTERNAL_URLS=mapping):
            self.assertEqual(
                region_internal('https://id.eu.shellui.com:443/oauth/mcp/token'),
                'http://identity-eu:8000/oauth/mcp/token',
            )
            self.assertEqual(
                region_internal('https://other.example/mcp'),
                'https://other.example/mcp',
            )

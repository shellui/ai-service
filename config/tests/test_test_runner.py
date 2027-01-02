import ast
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

from config import settings as service_settings


class RetryPauseTests(SimpleTestCase):
    """The suite does not wait for identity. A running service does."""

    def test_jwks_retries(self):
        self.assertEqual(settings.JWKS_RETRIES, 0)
        self.assertGreater(service_settings.JWKS_RETRIES, 0)

    def test_revocation_pause(self):
        # Read from the source, because the runner patches the value in this process.
        source = Path(settings.BASE_DIR, 'apps/connector/mcp_identity.py').read_text()
        values = [
            ast.literal_eval(node.value)
            for node in ast.parse(source).body
            if isinstance(node, ast.Assign) and node.targets[0].id == '_REVOCATION_RETRY_SECONDS'
        ]
        self.assertEqual(values, [1.0])

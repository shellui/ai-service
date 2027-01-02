"""Test runner that keeps blob writes off the real filesystem and S3 bucket."""

from __future__ import annotations

import tempfile
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.core.files.storage import default_storage
from django.test.runner import DiscoverRunner
from django.test.utils import override_settings


# Django's runner forces DEBUG false, then runs `manage.py check`. A short local
# SECRET_KEY must not fail that call. Production checks still see the real key.
_SUITE_CHECK_SECRET_KEY = 'test-suite-secret-key-not-for-production-0123456789abcd'


class IsolatedMediaDiscoverRunner(DiscoverRunner):
    """
    Force a local FileSystemStorage in a temp dir for the whole suite.

    ``override_settings(STORAGE_BACKEND='filesystem')`` does **not** rebuild
    ``STORAGES``, so tests would otherwise keep writing into the S3 bucket
    (or ``data/media``) from ``.env``. The temp dir is deleted when tests end.
    """

    def setup_test_environment(self, **kwargs):
        self._media_tmpdir = tempfile.TemporaryDirectory(prefix='shellui-storage-tests-')
        media_root = Path(self._media_tmpdir.name)
        self._media_override = override_settings(
            # No identity server runs next to the suite, so do not wait between tries to reach it.
            # Retry tests build their own JWKS client.
            JWKS_RETRIES=0,
            STORAGE_BACKEND='filesystem',
            MEDIA_ROOT=str(media_root),
            AWS_STORAGE_BUCKET_NAME='',
            AWS_ACCESS_KEY_ID='',
            AWS_SECRET_ACCESS_KEY='',
            AWS_S3_ENDPOINT_URL=None,
            STORAGES={
                'default': {
                    'BACKEND': 'django.core.files.storage.FileSystemStorage',
                    'OPTIONS': {
                        'location': str(media_root / 'objects'),
                        'base_url': f'{settings.MEDIA_URL}objects/',
                    },
                },
                'staticfiles': settings.STORAGES['staticfiles'],
            },
        )
        self._media_override.enable()
        location = Path(getattr(default_storage, 'location', '') or '').resolve()
        if not str(location).startswith(str(media_root.resolve())):
            raise RuntimeError(
                'Test storage is not isolated to the temp directory; '
                'refusing to run against S3 or the real MEDIA_ROOT.'
            )
        # Tests do not run identity. Default the company MCP policy to on;
        # suites that need refusal patch this symbol themselves.
        self._mcp_policy_patch = patch(
            'apps.connector.mcp_views.company_mcp_is_disabled',
            return_value=False,
        )
        self._mcp_policy_patch.start()
        self._revocation_pause_patch = patch('apps.connector.mcp_identity._REVOCATION_RETRY_SECONDS', 0)
        self._revocation_pause_patch.start()
        super().setup_test_environment(**kwargs)

    def run_checks(self, databases):
        with override_settings(SECRET_KEY=_SUITE_CHECK_SECRET_KEY):
            super().run_checks(databases)

    def teardown_test_environment(self, **kwargs):
        try:
            super().teardown_test_environment(**kwargs)
        finally:
            pause = getattr(self, '_revocation_pause_patch', None)
            if pause is not None:
                pause.stop()
            policy = getattr(self, '_mcp_policy_patch', None)
            if policy is not None:
                policy.stop()
            override = getattr(self, '_media_override', None)
            if override is not None:
                override.disable()
            tmpdir = getattr(self, '_media_tmpdir', None)
            if tmpdir is not None:
                tmpdir.cleanup()

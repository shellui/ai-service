"""The published image stays root only long enough to chown, then drops to appuser."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
from pathlib import Path

from django.test import SimpleTestCase

BASE_DIR = Path(__file__).resolve().parents[2]
ENTRYPOINT = BASE_DIR / 'tools' / 'docker-entrypoint.sh'
DOCKERFILE = BASE_DIR / 'Dockerfile'


def _run(mode: list[str]) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as tmp:
        bindir = Path(tmp) / 'bin'
        bindir.mkdir()
        log = Path(tmp) / 'setpriv.log'
        stub = bindir / 'setpriv'
        stub.write_text(
            '#!/bin/sh\n'
            'reuid=""\n'
            'while [ $# -gt 0 ]; do\n'
            '  case "$1" in\n'
            '    --reuid=*) reuid="${1#--reuid=}" ;;\n'
            '    --) shift; break ;;\n'
            '  esac\n'
            '  shift\n'
            'done\n'
            'printf "%s %s\\n" "$reuid" "$*" >> "$SETPRIV_LOG"\n'
            'exit 0\n',
            encoding='utf-8',
        )
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
        env = os.environ.copy()
        env.update(
            {
                'PATH': f'{bindir}:{env.get("PATH", "")}',
                'SETPRIV_LOG': str(log),
                'DEBUG': 'true',
                'APP_USER': 'appuser',
                'SQLITE_PATH': str(Path(tmp) / 'data' / 'db.sqlite3'),
                'HOME': tmp,
            }
        )
        completed = subprocess.run(
            ['bash', str(ENTRYPOINT), *mode],
            cwd=tmp,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        recorded = log.read_text(encoding='utf-8') if log.exists() else ''
        return completed.returncode, recorded


class EntrypointUserTests(SimpleTestCase):
    def test_gunicorn_and_celery_run_as_appuser(self):
        code, web = _run(['web'])
        self.assertEqual(code, 0, web)
        web_lines = [line for line in web.splitlines() if line.strip()]
        self.assertGreaterEqual(len(web_lines), 1)
        self.assertTrue(all(line.startswith('appuser ') for line in web_lines), web)
        self.assertIn('gunicorn', web_lines[-1])
        self.assertIn('USER=appuser', web_lines[-1])

        code, worker = _run(['worker', 'celery', '-A', 'config', 'worker'])
        self.assertEqual(code, 0, worker)
        self.assertIn('appuser env HOME=/home/appuser USER=appuser celery -A config worker', worker)

        missing, recorded = _run(['worker'])
        self.assertNotEqual(missing, 0)
        self.assertEqual(recorded, '')

    def test_image_has_no_user_instruction(self):
        text = DOCKERFILE.read_text(encoding='utf-8')
        self.assertNotRegex(text, r'(?m)^USER\s')
        self.assertIn('DS-0002', text)
        self.assertIn('setpriv', text)
        self.assertIn('--reuid=appuser', text)

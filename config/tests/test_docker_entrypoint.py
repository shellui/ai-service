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
HEALTHCHECK = BASE_DIR / 'tools' / 'docker-healthcheck.sh'
DOCKERFILE = BASE_DIR / 'Dockerfile'


def _run(mode: list[str], *, uid: str = '0', appuser: str = 'missing') -> tuple[int, str, str, str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        bindir = Path(tmp) / 'bin'
        bindir.mkdir()
        log = Path(tmp) / 'setpriv.log'
        chown_log = Path(tmp) / 'chown.log'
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
        id_stub = bindir / 'id'
        id_stub.write_text(
            '#!/bin/sh\n'
            'if [ "${1:-}" = "-u" ] && [ -n "${2:-}" ]; then\n'
            '  if [ "$FAKE_APPUSER" = "present" ]; then\n'
            '    echo 1501\n'
            '    exit 0\n'
            '  fi\n'
            '  echo "id: no such user" >&2\n'
            '  exit 1\n'
            'fi\n'
            'echo "$FAKE_UID"\n'
            'exit 0\n',
            encoding='utf-8',
        )
        id_stub.chmod(id_stub.stat().st_mode | stat.S_IEXEC)
        chown = bindir / 'chown'
        chown.write_text(
            '#!/bin/sh\n'
            'echo "$*" >> "$CHOWN_LOG"\n'
            'exit 1\n',
            encoding='utf-8',
        )
        chown.chmod(chown.stat().st_mode | stat.S_IEXEC)
        env = os.environ.copy()
        env.update(
            {
                'PATH': f'{bindir}:{env.get("PATH", "")}',
                'SETPRIV_LOG': str(log),
                'CHOWN_LOG': str(chown_log),
                'FAKE_UID': uid,
                'FAKE_APPUSER': appuser,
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
        chowned = chown_log.read_text(encoding='utf-8') if chown_log.exists() else ''
        return completed.returncode, recorded, completed.stderr, completed.stdout, chowned


def _run_healthcheck(*, uid: str) -> tuple[int, str, str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        bindir = Path(tmp) / 'bin'
        bindir.mkdir()
        setpriv_log = Path(tmp) / 'setpriv.log'
        python_log = Path(tmp) / 'python.log'
        setpriv = bindir / 'setpriv'
        setpriv.write_text(
            '#!/bin/sh\n'
            'printf "%s\\n" "$*" >> "$SETPRIV_LOG"\n'
            'exit 0\n',
            encoding='utf-8',
        )
        setpriv.chmod(setpriv.stat().st_mode | stat.S_IEXEC)
        python = bindir / 'python'
        python.write_text(
            '#!/bin/sh\n'
            'printf "%s\\n" "$*" >> "$PYTHON_LOG"\n'
            'exit 0\n',
            encoding='utf-8',
        )
        python.chmod(python.stat().st_mode | stat.S_IEXEC)
        id_stub = bindir / 'id'
        id_stub.write_text(
            '#!/bin/sh\n'
            'echo "$FAKE_UID"\n'
            'exit 0\n',
            encoding='utf-8',
        )
        id_stub.chmod(id_stub.stat().st_mode | stat.S_IEXEC)
        env = os.environ.copy()
        env.update(
            {
                'PATH': f'{bindir}:{env.get("PATH", "")}',
                'SETPRIV_LOG': str(setpriv_log),
                'PYTHON_LOG': str(python_log),
                'FAKE_UID': uid,
                'APP_USER': 'appuser',
            }
        )
        completed = subprocess.run(
            ['sh', str(HEALTHCHECK)],
            cwd=tmp,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        recorded = setpriv_log.read_text(encoding='utf-8') if setpriv_log.exists() else ''
        py = python_log.read_text(encoding='utf-8') if python_log.exists() else ''
        return completed.returncode, recorded, py, completed.stderr


class EntrypointUserTests(SimpleTestCase):
    def test_gunicorn_and_celery_run_as_appuser(self):
        code, web, _err, _out, _chown = _run(['web'])
        self.assertEqual(code, 0, web)
        web_lines = [line for line in web.splitlines() if line.strip()]
        self.assertGreaterEqual(len(web_lines), 1)
        self.assertTrue(all(line.startswith('appuser ') for line in web_lines), web)
        self.assertIn('gunicorn', web_lines[-1])
        self.assertIn('USER=appuser', web_lines[-1])

        code, worker, _err, _out, _chown = _run(['worker', 'celery', '-A', 'config', 'worker'])
        self.assertEqual(code, 0, worker)
        self.assertIn('appuser env HOME=/home/appuser USER=appuser celery -A config worker', worker)

        missing, recorded, _err, _out, _chown = _run(['worker'])
        self.assertNotEqual(missing, 0)
        self.assertEqual(recorded, '')

    def test_non_root_skips_setpriv_and_chown(self):
        code, recorded, err, out, chowned = _run(['echo', 'ran'], uid='1500', appuser='present')
        self.assertEqual(code, 0, err)
        self.assertEqual(recorded, '')
        self.assertEqual(chowned, '')
        self.assertIn('Started as uid 1500, not root. Skipping chown and setpriv.', err)
        self.assertEqual(out.strip(), 'ran')

    def test_image_has_no_user_instruction(self):
        text = DOCKERFILE.read_text(encoding='utf-8')
        self.assertNotRegex(text, r'(?m)^USER\s')
        self.assertIn('DS-0002', text)
        self.assertIn('setpriv', text)
        self.assertIn('CMD ["/app/tools/docker-healthcheck.sh"]', text)
        script = HEALTHCHECK.read_text(encoding='utf-8')
        self.assertIn('--reuid="${APP_USER:-appuser}"', script)
        self.assertIn('id -u', script)

    def test_healthcheck_setpriv_only_when_root(self):
        code, recorded, py, err = _run_healthcheck(uid='0')
        self.assertEqual(code, 0, err)
        self.assertIn('--reuid=appuser', recorded)
        self.assertIn('/app/tools/healthcheck.py', recorded)
        self.assertEqual(py, '')

        code, recorded, py, err = _run_healthcheck(uid='1500')
        self.assertEqual(code, 0, err)
        self.assertEqual(recorded, '')
        self.assertIn('/app/tools/healthcheck.py', py)

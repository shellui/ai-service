"""TRACE is refused with the same security headers as other responses."""

from django.test import Client, SimpleTestCase


class TraceSecurityHeaderTests(SimpleTestCase):
    def test_trace_405_carries_security_headers(self):
        client = Client()
        get = client.get('/.well-known/jwks.json')
        trace = client.generic('TRACE', '/.well-known/jwks.json')
        self.assertEqual(get.status_code, 200)
        self.assertEqual(trace.status_code, 405)
        for header in (
            'X-Content-Type-Options',
            'Referrer-Policy',
            'Cross-Origin-Opener-Policy',
            'X-Frame-Options',
        ):
            self.assertEqual(trace[header], get[header])
        self.assertTrue(trace['X-Request-ID'])

        docs = client.generic('TRACE', '/api/docs/')
        self.assertEqual(docs.status_code, 405)
        self.assertEqual(docs['X-Frame-Options'], 'DENY')
        self.assertEqual(docs['X-Content-Type-Options'], 'nosniff')
        self.assertEqual(docs['Cross-Origin-Opener-Policy'], get['Cross-Origin-Opener-Policy'])

        live = client.generic('TRACE', '/health/live')
        self.assertEqual(live.status_code, 405)
        self.assertEqual(live['X-Frame-Options'], 'DENY')
        self.assertEqual(live['Referrer-Policy'], get['Referrer-Policy'])
        self.assertEqual(client.get('/health/live').status_code, 200)

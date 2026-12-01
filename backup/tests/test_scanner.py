import contextlib
import io
import unittest
from unittest.mock import Mock, patch

import scanner


class OriginProbeTests(unittest.TestCase):
    def test_probes_include_independent_origins_and_target_hostname(self):
        self.assertEqual(scanner.probe_origins('https://example.com:8443/path'), [
            'http://evil.com', 'https://evil.com', 'null',
            'https://example.com.evil.com', 'https://evil.example.com',
        ])

    def test_ip_address_has_no_dns_derived_probes(self):
        self.assertEqual(len(scanner.probe_origins('http://[::1]:8080')), 3)

    @patch('scanner.requests.get')
    def test_each_request_sends_its_origin(self, get):
        get.return_value = Mock(status_code=200, headers={})
        for origin in scanner.probe_origins('https://example.com'):
            scanner.send_request('https://example.com', {}, origin)
            self.assertEqual(get.call_args.kwargs['headers']['Origin'], origin)

    def test_analysis_matches_sent_origin(self):
        headers = dict(allowOrigin='https://evil.com', allowCreds='true',
                       allowMethods='N/A', allowControl='N/A',
                       exposeHeaders='N/A', controlMaxAge='N/A')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            scanner.analyze_repsonse('https://example.com', headers, 'http://evil.com')
        self.assertNotIn('CRITICAL', output.getvalue())
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            scanner.analyze_repsonse('https://example.com', headers, 'https://evil.com')
        self.assertIn('CRITICAL', output.getvalue())

    def test_null_origin_is_assessed_only_when_sent(self):
        headers = dict(allowOrigin='null', allowCreds='true', allowMethods='N/A',
                       allowControl='N/A', exposeHeaders='N/A', controlMaxAge='N/A')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            scanner.analyze_repsonse('https://example.com', headers, 'null')
        self.assertIn('HIGH', output.getvalue())


if __name__ == '__main__':
    unittest.main()

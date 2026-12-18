import io
import json
import os
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit

from hunter_osint import MAX_RESPONSE, LookupError, _NoRedirect, _request, candidates, lookup, lookup_bundle, query_spec


class OsintTests(unittest.TestCase):
    def test_only_exact_public_ips_and_hashes_are_candidates(self):
        bad = ['127.0.0.1', '10.0.0.1', '169.254.169.254', '::1', 'fe80::1%12', '203.0.113.1', '224.0.0.1', 'example.onion', 'https://1.1.1.1/payload', 'cmd /c echo 1.1.1.1']
        self.assertEqual(candidates(bad), [])
        self.assertEqual(candidates(['1.1.1.1', '1.1.1.1', 'A' * 64]), [('abuseipdb', '1.1.1.1'), ('circl', 'a' * 64), ('ripe', '1.1.1.1')])
        for value in bad:
            for provider in ('ripe', 'abuseipdb'):
                with self.assertRaises(LookupError):
                    query_spec(provider, value)

    def test_circl_known_file_is_context_without_verdict_and_stable_id(self):
        digest = 'a' * 64
        fetch = lambda url: (200, {'SHA-256': digest.upper(), 'FileName': 'fixture-only.bin', 'source': 'Mock fixture'})
        result = lookup('circl', digest, fetch=fetch)
        self.assertEqual(result['severity'], 'info')
        self.assertEqual(result['evidence']['status'], 'found')
        self.assertEqual(result['id'], lookup('circl', digest.upper(), fetch=fetch)['id'])
        self.assertEqual(lookup_bundle(result)['findings'][0]['evidence']['context']['source'], 'Mock fixture')

    def test_404_is_no_match_and_not_maliciousness(self):
        for provider, value in [('circl', 'b' * 32), ('ripe', '1.1.1.1')]:
            finding = lookup(provider, value, fetch=lambda url: (404, {}))
            self.assertEqual(finding['evidence']['status'], 'not_found')
            self.assertEqual(finding['severity'], 'info')
            self.assertIn('No ', finding['summary'])

    def test_ripe_validates_prefix_asn_and_provider_errors(self):
        good = {'status': 'ok', 'data': {'prefix': '1.1.1.0/24', 'asns': [13335]}}
        result = lookup('ripe', '1.1.1.1', fetch=lambda url, good=good: (200, good))
        self.assertEqual(result['evidence']['context']['asns'], ['13335'])
        for body in [{'status': 'error'}, {'status': 'ok', 'data': {'prefix': '8.8.8.0/24', 'asns': ['15169']}}, {'status': 'ok', 'data': {'prefix': '1.1.1.0/24', 'asns': ['not-asn']}}, {'status': 'ok', 'data': []}]:
            with self.assertRaises(LookupError):
                lookup('ripe', '1.1.1.1', fetch=lambda url, body=body: (200, body))
        with self.assertRaises(LookupError):
            lookup('circl', 'b' * 32, fetch=lambda url: (200, {'message': 'server error'}))

    def test_transport_timeout_limits_tls_and_http_errors(self):
        class Response(io.BytesIO):
            status = 200
        with patch('hunter_osint.build_opener') as build:
            build.return_value.open.return_value = Response(b'{}')
            self.assertEqual(_request('https://hashlookup.circl.lu/info'), (200, {}))
            self.assertEqual(build.return_value.open.call_args.kwargs['timeout'], 8)
            handlers = build.call_args.args
            https = next(handler for handler in handlers if hasattr(handler, '_context'))
            self.assertTrue(https._context.check_hostname)
        for raw in [b'[]', b'<html>', b'{"value":NaN}', b'x' * (MAX_RESPONSE + 1)]:
            with patch('hunter_osint.build_opener') as build:
                build.return_value.open.return_value = Response(raw)
                with self.assertRaises(LookupError):
                    _request('https://stat.ripe.net/data/network-info/data.json')
        with patch('hunter_osint.build_opener') as build:
            build.return_value.open.side_effect = HTTPError('https://host', 404, '', {}, None)
            self.assertEqual(_request('https://hashlookup.circl.lu/info'), (404, {}))
            for error in [HTTPError('https://host', 429, '', {}, None), URLError('TLS or timeout')]:
                build.return_value.open.side_effect = error
                with self.assertRaises(LookupError):
                    _request('https://hashlookup.circl.lu/info')
        with self.assertRaises(LookupError):
            _NoRedirect().redirect_request(None, None, 302, '', {}, 'http://localhost')

    def test_abuseipdb_header_only_and_bounded_allowlist(self):
        secret = 'fixture-abuse-secret'
        body = {'data': {'ipAddress': '1.1.1.1', 'abuseConfidenceScore': 20, 'totalReports': 3,
                         'numDistinctUsers': 2, 'countryCode': 'AU', 'isp': 'ISP ' + secret,
                         'hostnames': ['host.' + secret], 'lastReportedAt': '2026-01-02T03:04:05+00:00',
                         'reports': [{'comment': secret}], 'Key': secret}}
        calls = []
        def fetch(url, *, headers):
            calls.append((url, headers))
            return 200, body
        result = lookup('abuseipdb', '1.1.1.1', api_key=secret, max_age_days=7, fetch=fetch)
        url, headers = calls[0]
        self.assertEqual(headers, {'Key': secret})
        self.assertEqual(parse_qs(urlsplit(url).query), {'ipAddress': ['1.1.1.1'], 'maxAgeInDays': ['7']})
        self.assertNotIn(secret, url)
        self.assertNotIn(secret, json.dumps(result))
        context = result['evidence']['context']
        self.assertEqual(context['maxAgeInDays'], 7)
        self.assertEqual(context['abuseConfidenceScore'], 20)
        self.assertNotIn('reports', context)
        self.assertEqual(result['severity'], 'info')
        self.assertEqual(lookup_bundle(result)['entities'][0]['type'], 'ip')

    def test_abuseipdb_windows_and_ipv6_have_distinct_stable_ids(self):
        address = '2606:4700:4700::1111'
        body = {'data': {'ipAddress': address, 'abuseConfidenceScore': 0, 'totalReports': 0}}
        fetch = lambda url, **kwargs: (200, body)
        first = lookup('abuseipdb', address, api_key='fixture', max_age_days=7, fetch=fetch)
        same = lookup('abuseipdb', '2606:4700:4700:0:0:0:0:1111', api_key='fixture', max_age_days=7, fetch=fetch)
        other = lookup('abuseipdb', address, api_key='fixture', max_age_days=30, fetch=fetch)
        self.assertEqual(first['id'], same['id'])
        self.assertNotEqual(first['id'], other['id'])
        self.assertEqual(first['evidence']['status'], 'not_found')
        self.assertIn('zero reports does not establish safety', first['summary'])

    def test_abuseipdb_missing_key_and_invalid_days_do_not_query(self):
        with patch.dict(os.environ, {}, clear=True), patch('hunter_osint._request') as fetch:
            for days in (0, 366, True, 7.5, '7'):
                with self.assertRaises(LookupError):
                    lookup('abuseipdb', '1.1.1.1', api_key='fixture', max_age_days=days)
            with self.assertRaises(LookupError):
                lookup('abuseipdb', '1.1.1.1')
            for key in ('abc\r\nInjected: value', 'key space', 'nonascii-ñ'):
                with self.assertRaises(LookupError):
                    lookup('abuseipdb', '1.1.1.1', api_key=key)
            fetch.assert_not_called()

    def test_abuseipdb_environment_key_is_used_without_export(self):
        body = {'data': {'ipAddress': '1.1.1.1', 'abuseConfidenceScore': 0, 'totalReports': 0}}
        with patch.dict(os.environ, {'ABUSEIPDB_API_KEY': 'fixture-environment-secret'}), patch('hunter_osint._request', return_value=(200, body)) as fetch:
            result = lookup('abuseipdb', '1.1.1.1')
            self.assertEqual(fetch.call_args.kwargs['headers']['Key'], 'fixture-environment-secret')
            self.assertNotIn('fixture-environment-secret', json.dumps(result))

    def test_abuseipdb_rejects_mismatched_errors_or_invalid_metrics(self):
        base = {'ipAddress': '1.1.1.1', 'abuseConfidenceScore': 2, 'totalReports': 1}
        bad = [{'data': []}, {'errors': [{'detail': 'server failed'}], 'data': base}]
        for field, value in [('ipAddress', '8.8.8.8'), ('abuseConfidenceScore', True), ('abuseConfidenceScore', 101), ('totalReports', -1), ('numDistinctUsers', False), ('hostnames', ['ok', 12]), ('lastReportedAt', 'unknown'), ('lastReportedAt', '2026-01-01'), ('isTor', 'false')]:
            bad.append({'data': {**base, field: value}})
        for body in bad:
            with self.subTest(body=body), self.assertRaises(LookupError):
                lookup('abuseipdb', '1.1.1.1', api_key='fixture', fetch=lambda url, body=body, **kwargs: (200, body))

    def test_abuseipdb_auth_quota_and_transport_errors_never_expose_secret(self):
        secret = 'fixture-private-key'
        for status in (401, 403, 404, 429, 500):
            with self.subTest(status=status), self.assertRaises(LookupError) as raised:
                lookup('abuseipdb', '1.1.1.1', api_key=secret, fetch=lambda url, status=status, **kwargs: (status, {'errors': [{'detail': secret}]}))
            self.assertIn(str(status), str(raised.exception))
            self.assertNotIn(secret, str(raised.exception))
        for error in (URLError(secret), OSError(secret), ValueError(secret), LookupError(secret)):
            with patch('hunter_osint._request', side_effect=error), self.assertRaises(LookupError) as raised:
                lookup('abuseipdb', '1.1.1.1', api_key=secret)
            self.assertNotIn(secret, str(raised.exception))
            self.assertIsNone(raised.exception.__cause__)

    def test_credential_transport_is_fixed_host_without_redirects(self):
        class Response(io.BytesIO):
            status = 200
        with patch('hunter_osint.build_opener') as build:
            build.return_value.open.return_value = Response(b'{}')
            _request('https://api.abuseipdb.com/api/v2/check?ipAddress=1.1.1.1', headers={'Key': 'fixture-key'})
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header('Key'), 'fixture-key')
            self.assertEqual(request.method if hasattr(request, 'method') else request.get_method(), 'GET')
            self.assertTrue(any(isinstance(handler, _NoRedirect) for handler in build.call_args.args))
        with self.assertRaises(LookupError):
            _request('https://evil.example/?x=1', headers={'Key': 'fixture-key'})


class AbuseUiTests(unittest.TestCase):
    def app(self):
        from streamlit.testing.v1 import AppTest
        return AppTest.from_string("from hunter_osint import render_enrichment\nrender_enrichment(['1.1.1.1'], key='test_ip')", default_timeout=10)

    def test_no_automatic_query_and_disabled_without_key(self):
        with patch.dict(os.environ, {'ABUSEIPDB_API_KEY': ''}), patch('hunter_osint.lookup') as lookup_mock:
            app = self.app().run()
            self.assertFalse(app.exception)
            lookup_mock.assert_not_called()
            self.assertTrue(app.button[0].disabled)
            self.assertEqual(app.text_input[0].value, '')
            self.assertEqual(app.text_input[0].proto.type, 1)  # Streamlit TextInput.PASSWORD

    def test_query_cache_is_separate_for_each_window_and_no_key_in_results(self):
        body = {'data': {'ipAddress': '1.1.1.1', 'abuseConfidenceScore': 10, 'totalReports': 2}}
        with patch.dict(os.environ, {'ABUSEIPDB_API_KEY': ''}), patch('hunter_osint._request', return_value=(200, body)) as fetch:
            app = self.app().run()
            app.text_input[0].input('fixture-session-key').run()
            self.assertFalse(app.button[0].disabled)
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertEqual(fetch.call_count, 1)
            self.assertTrue(app.button[0].disabled)
            cache = app.session_state['test_ip_cache']
            self.assertIn('abuseipdb:1.1.1.1:days:30', cache)
            self.assertNotIn('fixture-session-key', json.dumps(cache))
            app.number_input[0].set_value(7).run()
            self.assertFalse(app.button[0].disabled)
            app.button[0].click().run()
            self.assertFalse(app.exception)
            self.assertEqual(fetch.call_count, 2)
            self.assertIn('abuseipdb:1.1.1.1:days:7', app.session_state['test_ip_cache'])

    def test_imported_arbitrary_evidence_is_not_a_cached_provider_result(self):
        from streamlit.testing.v1 import AppTest
        base = {'ipAddress': '1.1.1.1', 'maxAgeInDays': 30, 'abuseConfidenceScore': 20, 'totalReports': 2}
        contexts = [None, [], 'invalid', {}, {**base, 'abuseConfidenceScore': '20'},
                    {**base, 'abuseConfidenceScore': True}, {**base, 'totalReports': -1},
                    {**base, 'maxAgeInDays': 30.0}, {**base, 'ipAddress': '8.8.8.8'}]
        findings = [{'summary': 'Imported from another app', 'evidence': {'provider_id': 'abuseipdb', 'query': '1.1.1.1', 'context': item, 'status': 'found'}} for item in contexts]
        findings += [{'summary': 'Malformed evidence', 'evidence': []}, {'summary': 'Malformed evidence', 'evidence': None}]
        script = """import streamlit as st
from hunter_osint import render_enrichment
class Store:
    def list_findings(self, case_id):
        return st.session_state['fixture_findings']
render_enrichment(['1.1.1.1'], key='test_ip', store=Store(), case_id='fixture-case')
"""
        with patch.dict(os.environ, {'ABUSEIPDB_API_KEY': 'fixture-only-key'}), patch('hunter_osint.lookup') as lookup_mock:
            app = AppTest.from_string(script, default_timeout=10)
            app.session_state['fixture_findings'] = findings
            # Also reject bad data seeded by another application's session cache.
            app.session_state['test_ip_cache'] = {'abuseipdb:1.1.1.1:days:30': findings[0]}
            app.run()
            self.assertFalse(app.exception)
            self.assertFalse(app.button[0].disabled)
            self.assertEqual(app.session_state['test_ip_cache'], {})
            self.assertFalse(app.metric)
            lookup_mock.assert_not_called()

    def test_valid_imported_abuse_evidence_reuses_only_its_window(self):
        from streamlit.testing.v1 import AppTest
        body = {'data': {'ipAddress': '1.1.1.1', 'abuseConfidenceScore': 10, 'totalReports': 2}}
        finding = lookup('abuseipdb', '1.1.1.1', api_key='fixture', fetch=lambda url, body=body, **kwargs: (200, body))
        script = """import streamlit as st
from hunter_osint import render_enrichment
class Store:
    def list_findings(self, case_id):
        return [st.session_state['fixture_finding']]
render_enrichment(['1.1.1.1'], key='test_ip', store=Store(), case_id='fixture-case')
"""
        with patch.dict(os.environ, {'ABUSEIPDB_API_KEY': 'fixture-only-key'}), patch('hunter_osint.lookup') as lookup_mock:
            app = AppTest.from_string(script, default_timeout=10)
            app.session_state['fixture_finding'] = finding
            app.run()
            self.assertFalse(app.exception)
            self.assertTrue(app.button[0].disabled)
            self.assertEqual(len(app.metric), 3)
            app.number_input[0].set_value(7).run()
            self.assertFalse(app.exception)
            self.assertFalse(app.button[0].disabled)
            self.assertFalse(app.metric)
            lookup_mock.assert_not_called()


if __name__ == '__main__':
    unittest.main()

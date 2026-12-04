import gzip
import json
from datetime import datetime, timezone
from typing import cast

import pytest
import requests

from swiftioc.cve_signals import build, concise_cve, main, parse_epss
from swiftioc.ransomware_live import _normalise_ioc
from swiftioc.models import normalize_value


class SignalResponse:
    def __init__(self, content, status=200):
        self.content = content
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(str(self.status_code))

    def json(self):
        return json.loads(self.content)


def signal_inputs(tmp_path, count):
    feed = tmp_path / 'feed.jsonl'
    feed.write_text('{"type":"cve","indicator":"CVE-2026-1000"}\n', encoding='utf-8')
    groups = tmp_path / 'groups.json'
    ids = [f'CVE-2026-{2000 + index}' for index in range(count)]
    groups.write_text(json.dumps({'cves': [{'cve_id': cve} for cve in ids]}), encoding='utf-8')
    return feed, groups, tmp_path / 'signals.json', ids


def test_official_batch_rotates_without_disabling_epss_when_group_list_grows(tmp_path, monkeypatch):
    monkeypatch.setattr('swiftioc.cve_signals.MAX_GROUP_CVES', 2)
    feed, groups, output, ids = signal_inputs(tmp_path, 3)

    class Session:
        def __init__(self):
            self.calls = []

        def get(self, url, **_):
            self.calls.append(url)
            if 'epss' in url:
                return SignalResponse(gzip.compress(b'cve,epss,percentile\nCVE-2026-1000,0.1,0.9\n'))
            return SignalResponse(json.dumps({'cveMetadata': {'cveId': url.rsplit('/', 1)[1], 'state': 'PUBLISHED'}}).encode())

    session = Session()
    result = build(feed, groups, output, session=cast(requests.Session, session), now=datetime(2026, 11, 28, tzinfo=timezone.utc))
    assert result['items']['CVE-2026-1000']['epss']['probability'] == .1
    assert result['official_coverage']['requested'] == 2
    assert result['official_coverage']['deferred'] == 1
    session.calls = []
    second = build(feed, groups, output, session=cast(requests.Session, session), now=datetime(2026, 11, 29, tzinfo=timezone.utc))
    assert session.calls[1].endswith(ids[2]), 'Unattempted record must enter the next bounded batch'
    assert second['official_coverage']['without_details'] == 0


def test_rate_limit_stops_batch_and_preserves_original_detail_age(tmp_path):
    feed, groups, output, ids = signal_inputs(tmp_path, 2)
    old_date = '2026-10-01T00:00:00Z'
    output.write_text(json.dumps({'schema_version': 1, 'generated_at': old_date, 'items': {
        ids[0]: {'official_cve': {'status': 'PUBLISHED', 'checked_at': old_date, 'description': 'Retained detail'}}}}), encoding='utf-8')

    class Session:
        def __init__(self):
            self.calls = []

        def get(self, url, **_):
            self.calls.append(url)
            if 'epss' in url:
                return SignalResponse(gzip.compress(b'cve,epss,percentile\nCVE-2026-1000,0.1,0.9\n'))
            return SignalResponse(b'{}', 429)

    session = Session()
    result = build(feed, groups, output, session=cast(requests.Session, session), now=datetime(2026, 11, 29, tzinfo=timezone.utc))
    assert len(session.calls) == 2
    assert result['official_coverage']['rate_limited'] is True
    assert result['items'][ids[0]]['official_cve']['checked_at'] == old_date
    assert result['official_coverage']['retained'] == 1
    assert result['generated_at'].startswith('2026-11-29')


@pytest.mark.parametrize('record', [None, [], {'cveMetadata': []}, {'cveMetadata': {'cveId': 'wrong'}}])
def test_malformed_official_envelopes_do_not_break_enrichment(record):
    assert concise_cve(record, 'CVE-2026-1000') is None


def test_malformed_optional_official_fields_are_ignored():
    detail = concise_cve({'cveMetadata': {'cveId': 'CVE-2026-1000', 'state': 'PUBLISHED'}, 'containers': {
        'cna': {'descriptions': [{'lang': None, 'value': 'invalid'}], 'affected': [{'versions': None}], 'references': None},
        'adp': [{'providerMetadata': None, 'metrics': None}],
    }}, 'CVE-2026-1000')
    assert detail is not None and detail['description'] == ''


def test_ransomware_url_identity_keeps_path_case_and_normalizes_host():
    assert _normalise_ioc('url', 'HXXPS://EXAMPLE[.]ORG/Payload?ID=AbC') == ('url', 'https://example.org/Payload?ID=AbC')
    assert _normalise_ioc('url', 'https://example.org/payload?ID=AbC') != _normalise_ioc('url', 'https://example.org/Payload?ID=AbC')


def test_urls_without_a_path_preserve_query_and_fragment_case():
    assert normalize_value('url', 'HTTPS://EXAMPLE.ORG?Token=AbC#Fragment') == 'https://example.org?Token=AbC#Fragment'
    assert normalize_value('url', 'https://[2001:DB8::1]?ID=AbC') == 'https://[2001:db8::1]?ID=AbC'
    assert normalize_value('url', 'ftp://User:Secret@HOST#Case') == 'ftp://User:Secret@host#Case'


def test_one_malformed_epss_target_does_not_discard_other_valid_scores():
    _, scores = parse_epss(gzip.compress(b'cve,epss,percentile\nCVE-2026-1000,invalid,0.9\nCVE-2026-2000,0.2,0.95\n'),
                           {'CVE-2026-1000', 'CVE-2026-2000'})
    assert scores == {'CVE-2026-2000': {'probability': .2, 'percentile': .95}}


def test_first_optional_signal_network_failure_does_not_abort_core_publication(monkeypatch, capsys):
    monkeypatch.setattr('sys.argv', ['cve-signals'])

    def unavailable(*_, **__):
        raise requests.ConnectionError('Public source unavailable')

    monkeypatch.setattr('swiftioc.cve_signals.build', unavailable)
    assert main() == 0
    assert '::warning::Public CVE signals unavailable' in capsys.readouterr().out

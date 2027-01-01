"""Exercise clipboard output using small saved-result DOM projections only."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize('kind', ['gpe', 'mixed', 'detail'])
def test_saved_gpe_clipboard_never_borrows_legacy_verdict_columns(kind):
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node is required for the bundled clipboard script test')
    asset = Path(__file__).resolve().parents[1] / 'benchmarks/scripts/web/copy-tsv.js'
    script = r'''
const fs = require('fs');
const vm = require('vm');
const kind = process.argv[2];
const text = value => ({textContent: value});
const empty = {querySelector: () => null, querySelectorAll: () => []};
const labels = ['Subject', 'GPE Saved status', 'GPE Candidate role', 'GPE Candidate',
  'GPE Scope digest', 'GPE Coverage', 'GPE Verified', 'GPE Verification', 'GPE BinRadar'];
const savedRow = {...empty, dataset: {run: 'saved-run', workdir: '/saved'},
  cells: ['=saved', 'evaluated', 'selected', 'candidate-1', 'scope-1', 'partial',
    'false', 'not_run', 'not_run'].map(text),
  querySelector: selector => selector === 'th a' ? text('=saved') : null};
const gpe = {tHead: {rows: [{cells: labels.map(text)}]}, tBodies: [{rows: [savedRow]}]};
const metrics = ['Target removed', 'Target → normal', 'Branch match', 'Known outcomes'];
function arm(mode, status) {
  let next = null;
  for (let i = 0; i < 4; i++) next = {...empty, textContent: 'N/A', nextElementSibling: next};
  return {...empty, dataset: {other: '', unknown: ''}, nextElementSibling: next,
    querySelector: selector => selector === 'a' ? text(status) : null};
}
const legacyRow = {...empty, dataset: {run: 'legacy-run', workdir: '/legacy'},
  querySelector: selector => selector === 'th a' ? text('legacy') : null,
  querySelectorAll: selector => selector === '[data-arm]' ? [arm('no-llm', 'queued'), arm('llm', 'blocked')] : []};
const legacy = {...empty, tHead: {rows: [
  {cells: [text('Subject'), {...text('NO-LLM'), colSpan: 5}, {...text('LLM'), colSpan: 5}]},
  {cells: ['Result', ...metrics, 'Result', ...metrics].map(text)}]}, tBodies: [{rows: [legacyRow]}]};
const detailFields = {'Saved status': 'evaluated', 'Candidate': 'candidate-1', 'Statement': '=saved statement',
  'Coverage': 'partial', 'Verified': 'false', 'Verification': 'not_run', 'BinRadar': 'not_run'};
const card = {querySelectorAll: () => Object.entries(detailFields).map(([field, value]) =>
  ({...text(value), dataset: {field}}))};
let listener;
let copied;
const results = {
  querySelector(selector) {
    if (selector === 'table:not([data-gpe])') return kind === 'mixed' ? legacy : null;
    if (selector === 'table[data-gpe="overview"]') return kind === 'detail' ? null : gpe;
    if (selector === 'article[data-gpe]') return kind === 'detail' ? card : null;
    return null;
  },
  addEventListener: (event, handler) => { listener = handler; }
};
const status = text('');
const document = {getElementById: id => id === 'patch-results' ? results : status};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), {
  document, navigator: {clipboard: {writeText: async value => { copied = value; }}},
  clearTimeout() {}, setTimeout() {}, DOMException: class extends Error {}
});
const button = {dataset: {subject: kind === 'detail' ? '=saved' : '', mode: '', domain: 'all',
  run: 'saved-run', workdir: '/saved'}};
(async () => {
  await listener({target: {closest: () => button}});
  process.stdout.write(JSON.stringify({copied, status: status.textContent}));
})().catch(error => { console.error(error); process.exitCode = 1; });
'''
    completed = subprocess.run([node, '-e', script, str(asset), kind], check=True,
                               capture_output=True, text=True, timeout=3)
    output = json.loads(completed.stdout)
    lines = [line.split('\t') for line in output['copied'].splitlines()]
    assert len({len(line) for line in lines}) == 1
    assert 'Copied ' in output['status']
    if kind == 'detail':
        rows = {row[0]: dict(zip(lines[0], row)) for row in lines[1:]}
        assert rows['Verified']['GPE saved metadata'] == 'false'
        assert rows['Verification']['GPE saved metadata'] == 'not_run'
        assert rows['Statement']['GPE saved metadata'] == "'=saved statement"
        assert 'Δ' not in lines[0] and 'GPE count' not in lines[0]
    else:
        rows = {row[0]: dict(zip(lines[0], row)) for row in lines[1:]}
        saved = rows["'=saved"]
        assert saved['GPE Saved status'] == 'evaluated'
        assert saved['GPE Coverage'] == 'partial'
        assert saved['GPE Verified'] == 'false'
        assert saved['GPE Verification'] == saved['GPE BinRadar'] == 'not_run'
        assert saved['Run'] == 'saved-run' and saved['Workdir'] == ''
        if kind == 'mixed':
            assert saved['NO-LLM Result'] == saved['LLM Result'] == ''
            assert rows['legacy']['NO-LLM Result'] == 'queued'
            assert rows['legacy']['LLM Result'] == 'blocked'
            assert rows['legacy']['GPE Saved status'] == ''
        else:
            assert 'NO-LLM Result' not in lines[0] and 'Single result' not in lines[0]


@pytest.mark.parametrize('cases', [False, True])
def test_gpe_copied_tsv_preserves_compact_fields_and_named_arm(cases):
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node is required for the bundled clipboard script test')
    asset = Path(__file__).resolve().parents[1] / 'benchmarks/scripts/web/copy-tsv.js'
    records = ([{'id': 'system:0', 'domain': 'system', 'original': {'classification': 'normal'},
                 'neutral': {'alignment': 'normal'}, 'outcome': None, 'regression': None}]
               if cases else [
                   {'subject': 'fixture', 'attempt_id': 'A', 'arm': 'no-llm', 'evidence_stage': 'final',
                    'verification_status': 'not_rejected', 'verified': True,
                    'concrete_counts': {'total': 2, 'evaluated': 1}, 'held_out': {'total': 1, 'gaps': 1},
                    'execution_policy': {'case_timeout': 180}, 'mutation_counts': {'total': 0},
                    'pairing_basis': None, 'gpe_summary': None},
                   {'subject': 'fixture', 'attempt_id': 'A', 'arm': 'llm', 'evidence_stage': 'final',
                    'verification_status': 'rejected', 'verified': True,
                    'concrete_counts': {'total': 2, 'evaluated': 2}, 'held_out': {'total': 1, 'gaps': 0},
                    'execution_policy': {'case_timeout': 180}, 'mutation_counts': {'total': 0},
                    'pairing_basis': None, 'gpe_summary': None}])
    if not cases:
        for record in records:
            record.update(input_mode='frozen', budget_scope='frozen-consumer',
                          frozen_inputs={'cutoff_ms': 900, 'offered_count': 3, 'excluded_count': 2,
                                         'input_digest': 'a' * 64, 'source': 'source-corpus'},
                          input_scope={'system': {'usable': 2, 'unavailable': 1},
                                       'function': {'usable': 4}},
                          timing={'consumer_elapsed_seconds': 3},
                          source_cost={'elapsed_seconds': 7200})
    for record in records:
        record.update(saved_metadata={'private': '/host/raw'}, gpe_case_rows=[{'id': 'raw'}],
                      gpe_case_details={'raw': True}, dependencies=['/host/dependency'],
                      saved_file='/host/evidence.json', artifact_path='/host/binary',
                      collection_error='missing /host/saved.json')
    script = r'''
const fs = require('fs'), vm = require('vm');
const records = JSON.parse(process.argv[2]), cases = process.argv[3] === 'true';
let listener, copied;
const status = {textContent: ''};
const text = textContent => ({textContent});
const empty = {querySelector: () => null, querySelectorAll: () => []};
const legacy = {...empty, tHead: {rows: [{cells: [text('Subject · 0')]}]}, tBodies: [{rows: []}]};
const results = {
  querySelector: selector => selector === '[data-full-tsv]'
    ? {getAttribute: () => '/patches.tsv?snapshot=pinned'}
    : selector === 'table:not([data-gpe])' && !cases ? legacy : null,
  addEventListener: (event, handler) => {listener = handler;}
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), {
  document: {getElementById: id => id === 'patch-results' ? results : status},
  navigator: {clipboard: {writeText: async value => {copied = value;}}},
  fetch: async url => {
    if (url !== '/patches.tsv?snapshot=pinned&format=json') throw new Error('Wrong snapshot');
    return {ok: true, json: async () => records};
  },
  clearTimeout() {}, setTimeout() {}, DOMException: class extends Error {}
});
(async () => {
  await listener({target: {closest: () => ({dataset: {subject: cases ? 'fixture' : '', mode: '',
      domain: 'all', run: 'pinned-campaign', workdir: 'saved'}})}});
  process.stdout.write(copied);
})();
'''
    result = subprocess.run([node, '-e', script, str(asset), json.dumps(records), str(cases).lower()],
                            check=True, capture_output=True, text=True, timeout=3)
    lines = [line.split('\t') for line in result.stdout.splitlines()]
    rows = [dict(zip(lines[0], values)) for values in lines[1:]]
    assert len(rows) == len(records)
    excluded = {'saved_metadata', 'gpe_case_rows', 'gpe_case_details', 'dependencies', 'saved_file', 'artifact_path'}
    assert excluded.isdisjoint(lines[0]) and '/host/' not in result.stdout
    assert lines[0].count('Subject') == 1 and 'subject' not in lines[0]
    for source, copied in zip(records, rows):
        for key, value in source.items():
            if key in excluded:
                continue
            if key == 'collection_error':
                assert copied[key] == 'missing [path]'
                continue
            if isinstance(value, dict):
                assert json.loads(copied[key]) == value
            elif value is None:
                assert copied[key] == ''
            elif isinstance(value, bool):
                assert copied['Subject' if key == 'subject' else key] == str(value).lower()
            else:
                assert copied['Subject' if key == 'subject' else key] == str(value)
    if not cases:
        assert [row['verification_status'] for row in rows] == ['not_rejected', 'rejected']
        assert [row['arm'] for row in rows] == ['no-llm', 'llm']


def test_gpe_case_clipboard_reads_swapped_visible_page_without_script_data():
    node = shutil.which('node')
    if node is None:
        pytest.skip('Node is required for the bundled clipboard script test')
    asset = Path(__file__).resolve().parents[1] / 'benchmarks/scripts/web/copy-tsv.js'
    script = r'''
const fs = require('fs'), vm = require('vm');
let listener, current = 'system:0';
const copied = [], status = {textContent: ''};
const row = cells => ({cells: cells.map(textContent => ({textContent})), querySelector: () => null});
const results = {
  querySelector: selector => selector === 'table[data-gpe="cases"], table:not([data-gpe])'
    ? {rows: [row(['id', 'original', 'outcome']), row([current, '{"classification":"normal"}', 'normal'])]}
    : selector === '[data-full-tsv]' ? {getAttribute: () => '/must-not-fetch-page-copy'} : null,
  addEventListener: (event, handler) => {listener = handler;}
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), {
  document: {getElementById: id => id === 'patch-results' ? results : status},
  navigator: {clipboard: {writeText: async value => {copied.push(value);}}},
  fetch: () => {throw new Error('Copy page must not fetch another snapshot');},
  clearTimeout() {}, setTimeout() {}, DOMException: class extends Error {}
});
(async () => {
  const button = {dataset: {subject: 'fixture', mode: 'llm', domain: 'all', run: 'pinned', workdir: 'saved'}};
  await listener({target: {closest: () => button}});
  current = 'system:50'; // A poll/filter replaced the table, not its delegated listener.
  await listener({target: {closest: () => button}});
  process.stdout.write(JSON.stringify({copied, status: status.textContent}));
})().catch(error => {console.error(error); process.exitCode = 1;});
'''
    completed = subprocess.run([node, '-e', script, str(asset)], check=True,
                               capture_output=True, text=True, timeout=3)
    output = json.loads(completed.stdout)
    for expected, copied in zip(('system:0', 'system:50'), output['copied']):
        lines = [line.split('\t') for line in copied.splitlines()]
        row = dict(zip(lines[0], lines[1]))
        assert row['id'] == expected and json.loads(row['original']) == {'classification': 'normal'}
        assert row['Mode'] == 'llm' and row['Run'] == 'pinned'
    assert output['status'] == 'Copied 1 row as TSV'

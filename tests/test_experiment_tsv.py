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
        assert saved['Run'] == 'saved-run' and saved['Workdir'] == '/saved'
        if kind == 'mixed':
            assert saved['NO-LLM Result'] == saved['LLM Result'] == ''
            assert rows['legacy']['NO-LLM Result'] == 'queued'
            assert rows['legacy']['LLM Result'] == 'blocked'
            assert rows['legacy']['GPE Saved status'] == ''
        else:
            assert 'NO-LLM Result' not in lines[0] and 'Single result' not in lines[0]

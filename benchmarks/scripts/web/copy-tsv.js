// Read the displayed snapshot on click, not a second (possibly newer) HTTP response.
(() => {
  const results = document.getElementById('patch-results');
  const text = node => node?.textContent.trim() ?? '';

  function field(value) {
    // Keep each value in one cell. Treat formula-like names/predicates as text.
    const s = String(typeof value === 'string' && value.startsWith('/') ? '' : value ?? '')
      .replace(/[\t\r\n\0]+/g, ' ').replace(/(^|[\s("'=:])\/[^\s"'<>;,)\]}]+/g, '$1[path]').trim();
    return /^[=+@\-"']/.test(s) ? "'" + s : s;
  }

  function measure(cell) {
    // Separate numeric support from the percentage: Sheets parses e.g. 3/4 as a date.
    const support = cell.querySelector('small');
    return support ? [text(cell.firstChild), ...text(support).split('/')] : [text(cell), '', ''];
  }

  function overview(table) {
    const groups = table.tHead.rows[1] ? Array.from(table.tHead.rows[0].cells).slice(1) : [];
    const rates = groups.length ? Array.from(table.tHead.rows[1].cells).slice(1, groups[0].colSpan).map(text) : [];
    const labels = name => [name, name + ' count', name + ' total'];
    const columns = ['Result', 'Predicate', 'Diagnostic only', 'Checkpoint only',
      ...rates.flatMap(labels), 'Other crashes', 'Unknown'];
    const native = Array.from(table.querySelector('[data-arm="single"]')?.querySelectorAll('[data-native]') ?? [],
      el => 'Single ' + el.dataset.native).flatMap(labels);
    const mutation = [...new Set(Array.from(table.querySelectorAll('.mutation [data-field]'), el => el.dataset.field))];
    const rows = [['Subject', ...groups.flatMap(group => columns.map(name => text(group) + ' ' + name)),
      'Matched pair', 'Single result', 'Single format', 'SELECT run', ...native,
      ...mutation.map(name => 'post-patch-single ' + name.replace(/^Mutation /, '')), 'Run', 'Workdir']];
    for (const row of table.tBodies[0].rows) {
      const subject = row.querySelector('th a');
      if (!subject) continue; // Predicate continuation or empty-state row.
      const values = [text(subject)];
      const single = row.querySelector('[data-arm="single"]');
      if (single) {
        values.push(...Array(groups.length * columns.length).fill(''), '', text(single.querySelector('a span')),
          text(single.querySelector('a small')), single.dataset.source,
          ...Array.from(single.querySelectorAll('[data-native]')).flatMap(measure));
        for (const name of mutation) values.push(text(single.querySelector(`[data-field="${name}"]`)));
      } else {
        const extra = row.nextElementSibling;
        for (const [i, result] of row.querySelectorAll('[data-arm]').entries()) {
          const expression = extra?.matches('.predicates') ? extra.cells[i] : null;
          const label = text(expression?.querySelector('span'));
          const code = text(expression?.querySelector('code'));
          values.push(text(result.querySelector('a')), ...columns.slice(1, 4).map(k => k === label ? code : ''));
          let cell = result;
          for (const rate of rates) {
            cell = cell.nextElementSibling;
            values.push(...measure(cell));
          }
          values.push(result.dataset.other, result.dataset.unknown);
        }
        values.push(text(row.querySelector('th small')), '', '', '', ...Array(native.length + mutation.length).fill(''));
      }
      values.push(row.dataset.run, row.dataset.workdir);
      rows.push(values);
    }
    return rows;
  }

  function comparison(table) {
    const cards = [...results.querySelectorAll('article')];
    const rows = [['Metric', ...cards.flatMap(card => {
      const name = text(card.querySelector('h3').firstChild);
      return [name, name + ' count', name + ' total'];
    }), 'Δ']];
    const fields = new Set(Array.from(results.querySelectorAll('[data-field]'), el => el.dataset.field));
    for (const label of fields) {
      const cells = cards.map(card => text(card.querySelector(`[data-field="${label}"]`)));
      rows.push([label, ...cells.flatMap(s => [s, '', '']), '']);
    }
    for (const metric of results.querySelectorAll('[data-native]')) {
      rows.push([metric.dataset.native, ...measure(metric), '']);
    }
    if (table) {
      for (const {cells} of table.tBodies[0].rows) {
        rows.push([text(cells[0]), ...measure(cells[1]), ...measure(cells[2]), text(cells[3])]);
      }
    }
    return rows;
  }

  function gpeOverview(table) {
    return [['Subject', ...Array.from(table.tHead.rows[0].cells).slice(1).map(text), 'Run', 'Workdir'],
      ...Array.from(table.tBodies[0].rows, row => [text(row.querySelector('th a')),
        ...Array.from(row.cells).slice(1).map(text), row.dataset.run, row.dataset.workdir])];
  }

  function mergeRows(left, right) {
    if (!left.length) return right;
    const columns = [...new Set([...left[0], ...right[0]])];
    return [columns, ...[left, right].flatMap(rows => rows.slice(1).map(row =>
      columns.map(column => row[rows[0].indexOf(column)] ?? '')))];
  }

  async function snapshot({subject, mode, domain, run, workdir}) {
    const table = results.querySelector(mode ? 'table[data-gpe="cases"], table:not([data-gpe])' : 'table:not([data-gpe])');
    const gpe = results.querySelector('table[data-gpe="overview"]');
    const gpeCard = results.querySelector('article[data-gpe]');
    // HTMX deliberately removes all script tags, including application/json.
    // A link survives swaps and addresses the already displayed, pinned rows.
    const saved = !mode && results.querySelector('[data-full-tsv]');
    let rows;
    if (saved) {
      const response = await fetch(saved.getAttribute('href') + '&format=json');
      if (!response.ok) throw new Error('Saved export unavailable; refresh the patch view.');
      const records = await response.json();
      // Full downloads retain raw evidence; clipboard rows are the compact view.
      const excluded = new Set(['saved_metadata', 'gpe_case_rows', 'gpe_case_details', 'dependencies',
        'metadata_conflicts', 'saved_file', 'artifact_path', 'run_directory', 'source_root']);
      const compact = value => {
        if (typeof value === 'string' && value.startsWith('/')) return '';
        if (Array.isArray(value)) return value.map(compact);
        if (value !== null && typeof value === 'object') return Object.fromEntries(
          Object.entries(value).filter(([key]) => !excluded.has(key)).map(([key, item]) => [key, compact(item)]));
        return value;
      };
      const columns = [...new Set(records.flatMap(record => Object.keys(record)))].filter(key => !excluded.has(key));
      const exported = [columns.map(key => key === 'subject' ? 'Subject' : key),
        ...records.map(record => columns.map(key => {
          const value = compact(record[key]);
          return value !== null && typeof value === 'object' ? JSON.stringify(value) : value;
        }))];
      rows = !subject && table ? mergeRows(overview(table), exported) : exported;
    } else if (mode) {
      if (!table) return [];
      rows = Array.from(table.rows).filter(row => !row.querySelector('.empty')).map(row => Array.from(row.cells, text));
    } else if (!subject && !gpe && !table) {
      return [];
    } else if (gpeCard) {
      rows = [['Field', 'GPE saved metadata'], ...Array.from(gpeCard.querySelectorAll('[data-field]'),
        el => [el.dataset.field, text(el)])];
    } else if (!subject && gpe) {
      rows = mergeRows(table ? overview(table) : [], gpeOverview(gpe));
    } else {
      rows = subject ? comparison(table) : overview(table);
    }
    const context = subject ? [run, workdir, domain, subject] : [domain];
    const labels = subject ? ['Run', 'Workdir', 'Domain', 'Subject'] : ['Domain'];
    if (mode) { labels.push('Mode'); context.push(mode); }
    if (mode === 'single') {
      labels.push('SELECT run'); context.push(results.querySelector('.page-links [data-source]')?.dataset.source);
    }
    const extra = labels.map((label, i) => [label, context[i]]).filter(([label]) => !rows[0]?.includes(label));
    return rows.map((row, i) => row.concat(extra.map(pair => pair[i ? 1 : 0])).map(field).join('\t'));
  }

  async function copy(tsv) {
    if (navigator.clipboard?.writeText) {
      try {
        await navigator.clipboard.writeText(tsv);
        return true;
      } catch (error) {
        if (!(error instanceof DOMException)) throw error;
      }
    }
    // LAN HTTP often has no Clipboard API. Keep the selection if automatic copy is denied.
    const dialog = document.getElementById('copy-manual');
    const area = dialog.querySelector('textarea');
    area.value = tsv;
    dialog.showModal();
    area.select();
    if (!document.execCommand?.('copy')) return false;
    dialog.close();
    return true;
  }

  const status = document.getElementById('copy-status');
  let timeout;
  results.addEventListener('click', async event => {
    const button = event.target.closest('#copy-tsv');
    if (!button) return;
    clearTimeout(timeout);
    status.textContent = '';
    button.disabled = true;
    try {
      const rows = await snapshot(button.dataset);
      if (rows.length < 2) status.textContent = 'No rows to copy';
      else if (await copy(rows.join('\n'))) {
        const count = rows.length - 1;
        status.textContent = `Copied ${count} ${count === 1 ? 'row' : 'rows'} as TSV`;
      }
    } catch (error) {
      status.textContent = error.message;
    } finally {
      button.disabled = false;
    }
    timeout = setTimeout(() => { status.textContent = ''; }, 3000);
  });
})();

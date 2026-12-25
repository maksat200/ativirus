const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
let current, run = 0;

async function api(url, options) {
  const r = await fetch(url, options);
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'Server error');
  return d;
}

function render(r) {
  current = r;
  const s = r.vt?.stats;
  $('report').hidden = false;
  $('report').className = r.level;
  $('report').innerHTML = `
    <h2 class="stamp">${esc(r.verdict)}</h2>
    <p>${esc(r.kind)}: <b>${esc(r.target)}</b><br>Checked ${esc(r.time)}</p>
    <p>Risk score: ${r.score} of 100</p><meter min="0" max="100" low="25" high="60" optimum="0" value="${r.score}"></meter>
    <p>${esc(r.note)}</p>
    <h3>Local analysis</h3>
    <ul>${r.findings.map(f => `<li>${esc(f.text)} (+${f.points})</li>`).join('') || '<li>No suspicious signs found</li>'}</ul>
    <h3>Details</h3><dl>${Object.entries(r.details).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>
    <h3>VirusTotal</h3>
    ${s ? `<p>Malicious: ${s.malicious || 0}, suspicious: ${s.suspicious || 0}, clean: ${(s.harmless || 0) + (s.undetected || 0)}</p>
    <div class="scroll"><table>${r.vt.engines.map(e => `<tr><td>${esc(e.name)}</td><td class="${esc(e.category)}">${esc(e.result || e.category)}</td></tr>`).join('')}</table></div>` : '<p>No data yet.</p>'}
    <div class="actions"><button id="pdf">Save as PDF</button><button id="json">Download JSON</button></div>`;
  $('pdf').onclick = () => print();
  $('json').onclick = () => {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(current, null, 2)], {type: 'application/json'}));
    a.download = 'report.json';
    a.click();
  };
}

async function poll(r, id) {
  for (let i = 0; i < 20; i++) {
    await new Promise(ok => setTimeout(ok, 20000));
    if (id !== run) return;
    try {
      const a = await api('/api/analysis/' + r.analysis_id);
      if (id !== run) return;
      if (a.done) {
        render(await api('/api/rescore', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({...r, vt: a.vt})}));
        $('status').textContent = 'Scan complete';
        return;
      }
    } catch (e) { $('status').textContent = e.message; }
  }
  $('status').textContent = 'The result is not ready. Try again later.';
}

async function check(e, url, body) {
  e.preventDefault();
  const id = ++run, buttons = document.querySelectorAll('form button');
  buttons.forEach(b => b.disabled = true);
  $('report').hidden = true;
  $('status').textContent = 'Scanning…';
  try {
    const r = await api(url, {method: 'POST', body});
    render(r);
    $('status').textContent = r.analysis_id ? 'Scan in progress, the report will update itself…' : '';
    if (r.analysis_id) poll(r, id);
  } catch (err) { $('status').textContent = err.message; }
  buttons.forEach(b => b.disabled = false);
}

$('fileForm').onsubmit = e => {
  const body = new FormData();
  body.append('file', $('file').files[0]);
  body.append('upload', $('upload').checked);
  check(e, '/api/file', body);
};
$('urlForm').onsubmit = e => {
  const body = new FormData();
  body.append('url', $('url').value);
  check(e, '/api/url', body);
};
const showName = () => $('fname').textContent = $('file').files[0]?.name || '';
$('file').onchange = showName;
['dragover', 'dragleave', 'drop'].forEach(type => $('drop').addEventListener(type, e => {
  e.preventDefault();
  $('drop').classList.toggle('over', type === 'dragover');
  if (type === 'drop' && e.dataTransfer.files.length) { $('file').files = e.dataTransfer.files; showName(); }
}));

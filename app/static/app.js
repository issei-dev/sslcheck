const urlsInput = document.querySelector('#urls');
const checkButton = document.querySelector('#checkButton');
const sampleButton = document.querySelector('#sampleButton');
const clearButton = document.querySelector('#clearButton');
const csvButton = document.querySelector('#csvButton');
const resultsSection = document.querySelector('#resultsSection');
const runStatus = document.querySelector('#runStatus');
const resultBody = document.querySelector('#resultBody');
const lineCount = document.querySelector('#lineCount');
const caFilter = document.querySelector('#caFilter');
const statusFilter = document.querySelector('#statusFilter');
const expiryFilter = document.querySelector('#expiryFilter');
const textFilter = document.querySelector('#textFilter');
const detailDialog = document.querySelector('#detailDialog');
const detailList = document.querySelector('#detailList');

let allResults = [];
let visibleResults = [];
let maxUrls = 100;

function inputLines() {
  return urlsInput.value.split(/\r?\n/).map(value => value.trim()).filter(Boolean);
}

function updateLineCount() {
  const count = inputLines().length;
  lineCount.textContent = `${count} / ${maxUrls}`;
  lineCount.classList.toggle('over', count > maxUrls);
}

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>'"]/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;'
  })[char]);
}

function formatDate(value) {
  if (!value) return '—';
  return new Intl.DateTimeFormat('ja-JP', {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', timeZoneName: 'short'
  }).format(new Date(value));
}

function statusBadge(result) {
  return `<span class="badge ${escapeHtml(result.status_level)}">${escapeHtml(result.status)}</span>`;
}

function renderSummary() {
  document.querySelector('#totalCount').textContent = allResults.length;
  document.querySelector('#okCount').textContent = allResults.filter(r => r.status_level === 'ok').length;
  document.querySelector('#warningCount').textContent = allResults.filter(r => r.status_level === 'warning').length;
  document.querySelector('#errorCount').textContent = allResults.filter(r => r.status_level === 'error').length;

  const current = caFilter.value;
  const cas = [...new Set(allResults.map(r => r.ca_estimate).filter(Boolean))].sort((a, b) => a.localeCompare(b, 'ja'));
  caFilter.innerHTML = '<option value="">すべて</option>' + cas.map(ca => `<option value="${escapeHtml(ca)}">${escapeHtml(ca)}</option>`).join('');
  caFilter.value = cas.includes(current) ? current : '';
}

function applyFilters() {
  const query = textFilter.value.trim().toLowerCase();
  const expiry = Number(expiryFilter.value);
  visibleResults = allResults.filter(result => {
    if (caFilter.value && result.ca_estimate !== caFilter.value) return false;
    if (statusFilter.value && result.status_level !== statusFilter.value) return false;
    if (expiryFilter.value && (result.days_remaining == null || result.days_remaining > expiry)) return false;
    const haystack = [result.input_url, result.host, result.issuer, result.subject, result.ca_estimate].join(' ').toLowerCase();
    return !query || haystack.includes(query);
  });
  renderTable();
}

function renderTable() {
  document.querySelector('#visibleCount').textContent = `${visibleResults.length}件を表示`;
  if (!visibleResults.length) {
    resultBody.innerHTML = '<tr><td colspan="7" class="empty">条件に一致する結果がありません。</td></tr>';
    return;
  }
  resultBody.innerHTML = visibleResults.map(result => {
    const rowIndex = allResults.indexOf(result);
    const host = result.host ? `${result.host}${result.port && result.port !== 443 ? ':' + result.port : ''}` : '—';
    const remaining = result.days_remaining == null ? '—' : `${result.days_remaining}日`;
    return `<tr>
      <td><strong class="url-cell">${escapeHtml(result.input_url)}</strong><span>${escapeHtml(host)}</span></td>
      <td>${escapeHtml(result.ca_estimate || '—')}</td>
      <td class="issuer-cell" title="${escapeHtml(result.issuer || result.error || '')}">${escapeHtml(result.issuer || result.error || '—')}</td>
      <td>${formatDate(result.not_after)}</td>
      <td class="days ${result.days_remaining != null && result.days_remaining <= 30 ? 'urgent' : ''}">${remaining}</td>
      <td>${statusBadge(result)}</td>
      <td><button class="detail-button" data-index="${rowIndex}" type="button">表示</button></td>
    </tr>`;
  }).join('');
}

function openDetail(index) {
  const result = allResults[index];
  const entries = [
    ['入力URL', result.input_url], ['接続先', result.host ? `${result.host}:${result.port}` : '—'],
    ['ステータス', result.status], ['エラー', result.error], ['CA推定', result.ca_estimate],
    ['Issuer', result.issuer], ['Subject', result.subject], ['SAN', (result.san || []).join('\n')],
    ['有効開始', formatDate(result.not_before)], ['有効期限', formatDate(result.not_after)],
    ['残日数', result.days_remaining == null ? '—' : `${result.days_remaining}日`],
    ['ホスト名一致', result.hostname_match == null ? '—' : (result.hostname_match ? '一致' : '不一致')],
    ['証明書チェーン', result.chain_trusted == null ? '—' : (result.chain_trusted ? '信頼済み' : '警告')],
    ['公開鍵', [result.public_key_algorithm, result.key_detail].filter(Boolean).join(' / ')],
    ['署名', [result.signature_algorithm, result.signature_hash].filter(Boolean).join(' / ')],
    ['シリアル番号', result.serial_number], ['TLS', result.tls_version], ['暗号スイート', result.cipher],
    ['応答時間', result.elapsed_ms == null ? '—' : `${result.elapsed_ms} ms`]
  ].filter(([, value]) => value != null && value !== '');
  detailList.innerHTML = entries.map(([label, value]) => `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`).join('');
  detailDialog.showModal();
}

async function runCheck() {
  const urls = inputLines();
  if (!urls.length) {
    alert('URLを1件以上入力してください。');
    return;
  }
  if (urls.length > maxUrls) {
    alert(`一度に確認できるURLは${maxUrls}件までです。`);
    return;
  }
  checkButton.disabled = true;
  runStatus.classList.remove('hidden');
  resultsSection.classList.add('hidden');
  try {
    const response = await fetch('/api/check', {
      method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({urls})
    });
    if (!response.ok) {
      let message = `HTTP ${response.status}`;
      try { message = (await response.json()).detail || message; } catch (_) {}
      throw new Error(message);
    }
    const data = await response.json();
    allResults = data.results || [];
    renderSummary();
    applyFilters();
    resultsSection.classList.remove('hidden');
    resultsSection.scrollIntoView({behavior: 'smooth', block: 'start'});
  } catch (error) {
    alert(`チェックに失敗しました。\n${error.message}`);
  } finally {
    runStatus.classList.add('hidden');
    checkButton.disabled = false;
  }
}

function exportCsv() {
  const headers = ['入力URL','ホスト','ポート','接続可否','ステータス','CA推定','Issuer','Subject','SAN','有効開始','有効期限','残日数','ホスト名一致','チェーン信頼','公開鍵方式','鍵詳細','署名アルゴリズム','TLS','暗号スイート','エラー'];
  const rows = visibleResults.map(r => [r.input_url,r.host,r.port,r.connected,r.status,r.ca_estimate,r.issuer,r.subject,(r.san || []).join(' | '),r.not_before,r.not_after,r.days_remaining,r.hostname_match,r.chain_trusted,r.public_key_algorithm,r.key_detail,r.signature_algorithm,r.tls_version,r.cipher,r.error]);
  const quote = value => `"${String(value ?? '').replaceAll('"', '""')}"`;
  const csv = '\uFEFF' + [headers, ...rows].map(row => row.map(quote).join(',')).join('\r\n');
  const url = URL.createObjectURL(new Blob([csv], {type: 'text/csv;charset=utf-8'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = `certificate-results-${new Date().toISOString().slice(0, 10)}.csv`;
  link.click();
  URL.revokeObjectURL(url);
}

urlsInput.addEventListener('input', updateLineCount);
checkButton.addEventListener('click', runCheck);
sampleButton.addEventListener('click', () => {
  urlsInput.value = 'https://www.google.com\nhttps://www.microsoft.com\nhttps://example.com';
  updateLineCount();
});
clearButton.addEventListener('click', () => {
  urlsInput.value = ''; allResults = []; resultsSection.classList.add('hidden'); updateLineCount(); urlsInput.focus();
});
csvButton.addEventListener('click', exportCsv);
[caFilter, statusFilter, expiryFilter].forEach(element => element.addEventListener('change', applyFilters));
textFilter.addEventListener('input', applyFilters);
resultBody.addEventListener('click', event => {
  const button = event.target.closest('.detail-button');
  if (button) openDetail(Number(button.dataset.index));
});
document.querySelector('#closeDialog').addEventListener('click', () => detailDialog.close());
detailDialog.addEventListener('click', event => { if (event.target === detailDialog) detailDialog.close(); });
async function loadSession() {
  try {
    const response = await fetch('/api/session', {headers: {'Accept': 'application/json'}});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const session = await response.json();
    maxUrls = session.max_urls || 100;
    document.querySelector('#sessionUser').textContent = session.user;
  } catch (_) {
    document.querySelector('#sessionUser').textContent = '認証情報を取得できません';
    checkButton.disabled = true;
  }
  updateLineCount();
}
loadSession();
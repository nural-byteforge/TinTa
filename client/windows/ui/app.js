(function poll() {
  fetch('/status')
    .then(r => r.json())
    .then(update)
    .catch(() => {})
    .finally(() => setTimeout(poll, 2000));
})();

function update(data) {
  const badge = document.getElementById('badge');
  badge.textContent = data.connected ? 'CONNECTED' : 'DISCONNECTED';
  badge.className = 'badge' + (data.connected ? ' connected' : '');

  const eps = data.endpoints || [];
  const healthy = eps.filter(e => e.state === 'healthy');
  document.getElementById('ep-ok').textContent = healthy.length + '/' + eps.length;

  const avgMs = healthy.length
    ? Math.round(healthy.reduce((s, e) => s + e.ewma_ms, 0) / healthy.length) + 'ms'
    : '–';
  document.getElementById('avg-latency').textContent = avgMs;

  const list = document.getElementById('ep-list');
  list.innerHTML = eps.map((ep, i) => {
    const label = ep.state === 'healthy' ? '● ' + Math.round(ep.ewma_ms) + 'ms' : ep.state;
    return `<div class="ep">
      <span class="ep-url">Server ${i + 1}</span>
      <span class="ep-state ${ep.state}">${label}</span>
    </div>`;
  }).join('');
}

(function () {
  const hostInput = document.getElementById('hostInput');
  const checkBtn = document.getElementById('checkBtn');
  const statusLine = document.getElementById('statusLine');
  const results = document.getElementById('results');
  const usernameLabel = document.getElementById('usernameLabel');

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = String(str);
    return div.innerHTML;
  }

  // ---- جلسة المستخدم ----
  fetch('/api/session')
    .then((r) => r.json())
    .then((data) => {
      if (!data.loggedIn) {
        window.location.href = '/login.html';
        return;
      }
      usernameLabel.textContent = data.username;
    });

  document.getElementById('logoutBtn').addEventListener('click', async () => {
    await fetch('/api/logout', { method: 'POST' });
    window.location.href = '/login.html';
  });

  // ---- تنفيذ الفحص ----
  async function runCheck() {
    const host = hostInput.value.trim();
    if (!host) return;

    checkBtn.disabled = true;
    checkBtn.textContent = '...جارٍ الفحص';
    statusLine.textContent = `جارٍ فحص ${host} ...`;
    statusLine.classList.remove('error');
    results.classList.remove('visible');

    try {
      const res = await fetch('/api/check', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host })
      });
      const data = await res.json();

      if (!res.ok) {
        statusLine.textContent = data.error || 'فشل الفحص.';
        statusLine.classList.add('error');
        return;
      }

      renderResults(data);
      statusLine.textContent = `تم الفحص بنجاح — ${data.host}`;
    } catch (err) {
      statusLine.textContent = 'تعذر الاتصال بالسيرفر.';
      statusLine.classList.add('error');
    } finally {
      checkBtn.disabled = false;
      checkBtn.textContent = 'فحص';
    }
  }

  checkBtn.addEventListener('click', runCheck);
  hostInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') runCheck();
  });

  // ---- عرض النتائج ----
  function renderResults(data) {
    document.getElementById('resultHost').textContent = data.host;
    document.getElementById('resultTime').textContent = 'وقت الفحص: ' + new Date(data.checkedAt).toLocaleString('ar-SA');

    renderPing(data.ping);
    renderSSL(data.ssl);
    renderDNS(data.dns);
    renderHTTP(data.http);

    results.classList.add('visible');
  }

  function renderPing(ping) {
    const wrap = document.getElementById('pingStats');
    wrap.innerHTML = '';

    const dot = document.createElement('span');
    dot.className = 'pulse-dot ' + (ping.alive ? 'up' : 'down');

    const title = document.createElement('div');
    document.getElementById('pingTitle')?.remove();
    title.id = 'pingTitle';
    title.style.marginBottom = '14px';
    title.appendChild(dot);
    title.append(ping.alive ? 'يستجيب' : 'لا يستجيب');
    wrap.parentElement.insertBefore(title, wrap);

    const stats = [
      ['avg', ping.avg],
      ['min', ping.min],
      ['max', ping.max],
      ['فقدان %', ping.packetLoss]
    ];

    stats.forEach(([label, val]) => {
      const box = document.createElement('div');
      box.className = 'ping-stat';
      const num = document.createElement('div');
      num.className = 'num';
      num.textContent = (val === undefined || val === null || val === 'unknown') ? '—' : val;
      const lbl = document.createElement('div');
      lbl.className = 'lbl';
      lbl.textContent = label;
      box.appendChild(num);
      box.appendChild(lbl);
      wrap.appendChild(box);
    });
  }

  function renderSSL(ssl) {
    const panel = document.getElementById('sslPanel');
    const body = document.getElementById('sslBody');
    body.innerHTML = '';
    panel.classList.remove('ok', 'bad');

    if (!ssl.valid) {
      panel.classList.add('bad');
      const row = document.createElement('div');
      row.className = 'ssl-row';
      row.innerHTML = `<span class="k">خطأ</span><span class="v">${escapeHtml(ssl.error || 'غير متاحة')}</span>`;
      body.appendChild(row);
      return;
    }

    panel.classList.add(ssl.expired ? 'bad' : 'ok');

    const rows = [
      ['الجهة المصدرة', ssl.issuer],
      ['صالحة من', ssl.validFrom],
      ['صالحة حتى', ssl.validTo],
      ['الأيام المتبقية', ssl.daysRemaining]
    ];
    rows.forEach(([k, v]) => {
      const row = document.createElement('div');
      row.className = 'ssl-row';
      const kEl = document.createElement('span');
      kEl.className = 'k';
      kEl.textContent = k;
      const vEl = document.createElement('span');
      vEl.className = 'v';
      vEl.textContent = v;
      row.appendChild(kEl);
      row.appendChild(vEl);
      body.appendChild(row);
    });

    const bar = document.createElement('div');
    bar.className = 'expiry-bar';
    const fill = document.createElement('div');
    const pct = Math.max(0, Math.min(100, (ssl.daysRemaining / 90) * 100));
    fill.style.width = pct + '%';
    if (ssl.daysRemaining < 14) fill.style.background = 'var(--status-down)';
    else if (ssl.daysRemaining < 30) fill.style.background = 'var(--status-warn)';
    bar.appendChild(fill);
    body.appendChild(bar);
  }

  function renderDNS(dns) {
    const table = document.getElementById('dnsTable');
    table.innerHTML = '';
    const order = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT'];

    order.forEach((type) => {
      const records = dns[type] || [];
      const tr = document.createElement('tr');
      const th = document.createElement('th');
      th.textContent = type;
      const td = document.createElement('td');

      if (records.length === 0) {
        td.innerHTML = '<span class="empty-val">لا يوجد</span>';
      } else {
        td.textContent = records
          .map((r) => {
            if (typeof r === 'string') return r;
            if (r.exchange) return `${r.exchange} (${r.priority})`;
            if (Array.isArray(r)) return r.join('');
            return JSON.stringify(r);
          })
          .join(' / ');
      }

      tr.appendChild(th);
      tr.appendChild(td);
      table.appendChild(tr);
    });
  }

  function renderHTTP(http) {
    const block = document.getElementById('httpBlock');
    const statusWrap = document.getElementById('httpStatusWrap');
    block.innerHTML = '';
    statusWrap.innerHTML = '';

    if (http.error) {
      block.textContent = 'خطأ: ' + http.error;
      return;
    }

    const pill = document.createElement('span');
    const sClass = 's' + String(http.statusCode)[0];
    pill.className = 'status-pill ' + sClass;
    pill.textContent = http.statusCode;
    const timeSpan = document.createElement('span');
    timeSpan.style.color = 'var(--text-muted)';
    timeSpan.style.fontSize = '0.85rem';
    timeSpan.textContent = http.responseTime + ' ms';
    statusWrap.appendChild(pill);
    statusWrap.appendChild(timeSpan);

    Object.entries(http.headers || {}).forEach(([k, v]) => {
      const line = document.createElement('div');
      const kEl = document.createElement('span');
      kEl.className = 'hk';
      kEl.textContent = k + ': ';
      line.appendChild(kEl);
      line.append(Array.isArray(v) ? v.join(', ') : String(v));
      block.appendChild(line);
    });
  }
})();

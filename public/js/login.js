(async () => {
  const $ = (id) => document.getElementById(id);
  const msg = $('msg'), btn = document.querySelector('button');
  let widget;
  try {
    const { turnstileSiteKey } = await (await fetch('/api/config')).json();
    widget = window.turnstile.render('#ts', { sitekey: turnstileSiteKey });
  } catch { msg.textContent = 'تعذر تحميل التحقق، حدّث الصفحة.'; }
  $('f').addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true; msg.textContent = '';
    try {
      const res = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: $('u').value.trim(), password: $('p').value, website: $('w').value, turnstileToken: window.turnstile.getResponse(widget) }) });
      if (res.ok) return location.assign('/verify.html');
      msg.textContent = (await res.json().catch(() => ({}))).error || 'محاولات كثيرة، انتظر قليلاً.';
      window.turnstile.reset(widget);
    } catch { msg.textContent = 'تعذر الاتصال بالسيرفر.'; }
    btn.disabled = false;
  });
})();

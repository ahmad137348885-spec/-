const $ = (id) => document.getElementById(id);
let left = 300;
const post = async (url, body) => {
  try {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    return { ok: r.ok, ...(await r.json()) };
  } catch { return { error: 'تعذر الاتصال، حاول بعد قليل.' }; }
};
const load = async () => {
  const r = await fetch('/api/pending');
  if (!r.ok) return location.assign('/login.html');
  const d = await r.json();
  $('mail').textContent = d.email; left = d.expiresIn;
};
load();
setInterval(() => {
  left = Math.max(0, left - 1);
  $('time').textContent = Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0');
}, 1000);
$('code').addEventListener('input', (e) => { e.target.value = e.target.value.replace(/\D/g, ''); });
$('f').addEventListener('submit', async (e) => {
  e.preventDefault();
  const r = await post('/api/verify', { code: $('code').value });
  if (r.ok) return location.assign('/dashboard.html');
  $('msg').textContent = r.error;
});
$('again').addEventListener('click', async () => {
  const r = await post('/api/resend');
  $('msg').textContent = r.ok ? 'أرسلنا رمزاً جديداً.' : r.error;
  if (r.ok) load();
});

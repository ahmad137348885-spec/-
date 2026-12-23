const nodemailer = require('nodemailer');
const { SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, MAIL_FROM } = process.env;
const transport = SMTP_HOST && nodemailer.createTransport({
  host: SMTP_HOST, port: Number(SMTP_PORT || 587), secure: SMTP_PORT === '465',
  requireTLS: true, auth: { user: SMTP_USER, pass: SMTP_PASS }
});

module.exports = async function sendCode(to, code) {
  const { BREVO_API_KEY } = process.env;
  if (BREVO_API_KEY) {
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST', signal: AbortSignal.timeout(8000),
      headers: { 'api-key': BREVO_API_KEY, 'content-type': 'application/json' },
      body: JSON.stringify({ sender: { name: 'مرصاد', email: MAIL_FROM }, to: [{ email: to }], subject: 'رمز الدخول إلى مرصاد',
        htmlContent: `<div dir="rtl"><h2>مرصاد</h2><p>رمز الدخول (صالح 5 دقائق):</p><h1 dir="ltr">${code}</h1></div>` })
    });
    if (!r.ok) throw new Error('Brevo ' + r.status);
    return;
  }
  if (!transport) return console.log(`[تطوير فقط] رمز التحقق لـ ${to}: ${code}`);
  await transport.sendMail({
    from: MAIL_FROM || SMTP_USER, to, subject: 'رمز الدخول إلى مرصاد',
    html: `<div dir="rtl" style="background:#0b2a3a;color:#fff;padding:32px;text-align:center;font-family:sans-serif">
<h2>مرصاد</h2><p>رمز الدخول الخاص بك</p>
<p style="font-size:36px;letter-spacing:10px;color:#ffb020" dir="ltr">${code}</p>
<p>صالح لمدة 5 دقائق. لا تشاركه مع أي شخص.</p></div>`
  });
};

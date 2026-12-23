# مرصاد

## النشر (Docker + Cloudflare Tunnel، بدون أي منفذ مفتوح)
1. `node scripts/setup.js` ثم املأ في `.env`: مفاتيح Turnstile و SMTP و TUNNEL_TOKEN.
2. Cloudflare > Zero Trust > Tunnels: أنشئ نفقاً، وانسخ رمزه، واربط دومينك بالخدمة `http://app:3000`.
3. `docker compose build`
4. `docker compose run --rm app node scripts/add-user.js admin you@example.com`
5. `docker compose up -d`

## إعدادات Cloudflare
Always Use HTTPS، وBot Fight Mode، وقاعدة Rate Limiting على مسار `/api/`.

## تجربة محلية
`npm install && npm run setup`، اضبط `NODE_ENV=development` ومفاتيح Turnstile التجريبية (أسفل `.env.example`)، ثم `npm run add-user -- admin you@example.com` و `npm start`.

## ملاحظات
- ضياع `DATA_KEY` يعني إعادة إنشاء المستخدمين.
- السجلات: `docker compose logs app`.
- الجلسات في الذاكرة: تنتهي عند إعادة التشغيل، وشغّل نسخة واحدة.

const fs = require('fs'), path = require('path'), crypto = require('crypto');
const root = path.join(__dirname, '..'), env = path.join(root, '.env');
if (fs.existsSync(env)) { console.log('.env موجود، لم يتغير شيء.'); process.exit(0); }
const hex = () => crypto.randomBytes(32).toString('hex');
let s = fs.readFileSync(path.join(root, '.env.example'), 'utf8');
s = s.replace(/^SESSION_SECRET=.*$/m, 'SESSION_SECRET=' + hex()).replace(/^DATA_KEY=.*$/m, 'DATA_KEY=' + hex());
fs.writeFileSync(env, s, { mode: 0o600 });
console.log('تم إنشاء .env بمفاتيح قوية. أكمل مفاتيح Turnstile و SMTP، واحتفظ بنسخة من DATA_KEY.');

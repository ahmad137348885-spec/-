// بيانات المستخدمين مشفّرة على القرص بـ AES-256-GCM
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const FILE = path.join(__dirname, 'data', 'users.enc');
const key = () => {
  if (!/^[0-9a-f]{64}$/i.test(process.env.DATA_KEY || '')) throw new Error('DATA_KEY مفقود: شغّل npm run setup');
  return Buffer.from(process.env.DATA_KEY, 'hex');
};
let envAdmin; // للاستضافة بلا قرص دائم: الحساب من متغيرات البيئة
exports.load = () => {
  const { ADMIN_USER, ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;
  if (ADMIN_USER) {
    if (!ADMIN_EMAIL || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) throw new Error('أكمل ADMIN_EMAIL و ADMIN_PASSWORD (12 حرفاً على الأقل)');
    envAdmin ||= [{ username: ADMIN_USER, email: ADMIN_EMAIL, passwordHash: require('bcrypt').hashSync(ADMIN_PASSWORD, 12) }];
    return envAdmin;
  }
  if (!fs.existsSync(FILE)) return [];
  const raw = fs.readFileSync(FILE);
  const d = crypto.createDecipheriv('aes-256-gcm', key(), raw.subarray(0, 12), { authTagLength: 16 });
  d.setAuthTag(raw.subarray(12, 28));
  return JSON.parse(Buffer.concat([d.update(raw.subarray(28)), d.final()]));
};
exports.save = (users) => {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key(), iv);
  const body = Buffer.concat([c.update(JSON.stringify(users)), c.final()]);
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE + '.tmp', Buffer.concat([iv, c.getAuthTag(), body]), { mode: 0o600 });
  fs.renameSync(FILE + '.tmp', FILE);
};

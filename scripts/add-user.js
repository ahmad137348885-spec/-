// استخدام: npm run add-user -- <username> <email>
require('dotenv').config({ path: require('path').join(__dirname, '..', '.env') });
const bcrypt = require('bcrypt'), readline = require('readline'), store = require('../store');
const [username, email] = process.argv.slice(2);
if (!/^[\w.-]{3,32}$/.test(username || '') || !/^\S+@\S+\.\S+$/.test(email || '')) {
  console.log('الاستخدام: npm run add-user -- <username> <email>'); process.exit(1);
}
const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
rl.question('كلمة المرور (12 حرفاً على الأقل، لن تظهر): ', async (pw) => {
  rl.close(); console.log();
  if (pw.length < 12 || Buffer.byteLength(pw) > 72) return console.log('الطول يجب أن يكون بين 12 و72.');
  const users = store.load();
  if (users.some((u) => u.username === username)) return console.log('المستخدم موجود.');
  users.push({ username, email, passwordHash: await bcrypt.hash(pw, 12) });
  store.save(users);
  console.log('تمت الإضافة.');
});
rl._writeToOutput = (t) => { if (t.startsWith('كلمة')) process.stdout.write(t); };

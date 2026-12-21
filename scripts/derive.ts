// Prints the header keys for /api/cron and /api/admin/* from ADMIN_SECRET (read from env, never argv).
import { derivedSecret } from '../server/util';
const s = process.env.ADMIN_SECRET ?? '';
if (s.length < 32) throw new Error('set ADMIN_SECRET (32+ chars)');
console.log('cron ', await derivedSecret(s, 'cron'));
console.log('admin', await derivedSecret(s, 'admin'));

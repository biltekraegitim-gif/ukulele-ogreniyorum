import { randomBytes, scrypt as scryptCb } from 'node:crypto';
import { promisify } from 'node:util';
const scrypt = promisify(scryptCb);
const password = process.argv[2];
if (!password) { console.error('Usage: npm run hash:admin -- "your-password"'); process.exit(1); }
const salt = randomBytes(16).toString('hex');
const hash = await scrypt(password, salt, 64);
console.log(`scrypt$${salt}$${Buffer.from(hash).toString('hex')}`);

import { randomBytes, randomInt, scrypt as scryptCallback, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import { neon } from '@neondatabase/serverless';

const scrypt = promisify(scryptCallback);
const CAPACITY = 50_000;
type Request = { method?: string; url?: string; headers: Record<string, string | string[] | undefined>; body?: unknown };
type Response = { status(code: number): Response; json(value: unknown): void; setHeader(name: string, value: string): void; end(): void };
type Session = { role: string; userId: string };

const id = () => randomBytes(16).toString('hex');
const digest = (value: string) => createHash('sha256').update(value).digest('hex');
const cookie = (req: Request) => String(req.headers.cookie || '').split(';').map((part) => part.trim()).find((part) => part.startsWith('ukulele_session='))?.slice('ukulele_session='.length);
const jsonError = (res: Response, status: number, error: string) => { res.status(status).json({ error }); };
const bodyObject = (value: unknown): Record<string, unknown> => value && typeof value === 'object' ? value as Record<string, unknown> : {};
const text = (value: unknown) => typeof value === 'string' ? value.trim() : '';
const integer = (value: unknown) => typeof value === 'number' && Number.isInteger(value) ? value : NaN;
const code = () => String(randomInt(10_000_000, 100_000_000));
const hashPassword = async (password: string) => {
  const salt = randomBytes(16).toString('hex');
  const hash = await scrypt(password, salt, 64) as Buffer;
  return `scrypt$${salt}$${hash.toString('hex')}`;
};
const verifyPassword = async (password: string, stored: string) => {
  const [scheme, salt, expected] = stored.split('$');
  if (scheme !== 'scrypt' || !salt || !/^[0-9a-f]{128}$/i.test(expected || '')) return false;
  const actual = await scrypt(password, salt, 64) as Buffer;
  const target = Buffer.from(expected, 'hex');
  return actual.length === target.length && timingSafeEqual(actual, target);
};

async function getSession(sql: any, req: Request): Promise<Session | null> {
  const value = cookie(req);
  if (!value) return null;
  const token = decodeURIComponent(value);
  const rows = await sql`SELECT role, user_id AS "userId" FROM sessions WHERE token_hash = ${digest(token)} AND expires_at > ${Date.now()} LIMIT 1`;
  return (rows as any[])[0] as Session || null;
}

async function issueSession(sql: any, req: Request, res: Response) {
  const token = randomBytes(32).toString('base64url');
  const maxAge = 30 * 86400_000;
  await sql`INSERT INTO sessions(token_hash, role, user_id, expires_at) VALUES (${digest(token)}, 'admin', 'kenan-ovali', ${Date.now() + maxAge})`;
  const secure = String(req.headers['x-forwarded-proto'] || '').includes('https') ? '; Secure' : '';
  res.setHeader('Set-Cookie', `ukulele_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(maxAge / 1000)}${secure}`);
}

async function adminInstitutions(sql: any, res: Response) {
  const [totals] = await sql`SELECT COALESCE(sum(student_limit) FILTER (WHERE active), 0)::int AS allocated, (SELECT count(*)::int FROM students) AS used FROM institutions`;
  const institutions = await sql`SELECT i.id, i.name, i.teacher_limit AS "teacherLimit", i.student_limit AS "studentLimit", (SELECT count(*)::int FROM teachers t WHERE t.institution_id=i.id) AS "teacherCount", (SELECT count(*)::int FROM students s WHERE s.institution_id=i.id) AS "studentCount" FROM institutions i ORDER BY i.created_at DESC`;
  for (const institution of institutions as Array<Record<string, unknown>>) {
    const codes = await sql`SELECT code, teacher_id AS "teacherId" FROM teacher_access_codes WHERE institution_id=${institution.id} ORDER BY created_at`;
    institution.teacherCodes = codes;
  }
  res.json({ capacity: { total: CAPACITY, allocated: Number(totals?.allocated || 0), used: Number(totals?.used || 0) }, institutions });
}

export default async function handler(req: Request, res: Response) {
  if (!process.env.DATABASE_URL) return jsonError(res, 503, 'Neon veritabanı bağlantısı yapılandırılmamış.');
  const sql: any = neon(process.env.DATABASE_URL);
  const url = new URL(req.url || '/', 'https://ukulele-ogreniyorum.vercel.app');
  const route = url.pathname.replace(/^\/api\/?/, '').replace(/\/$/, '');
  const method = (req.method || 'GET').toUpperCase();
  const body = bodyObject(req.body);

  try {
    // The credential row is created only by a successful first login matching the one-time
    // bootstrap value. Once stored, login verification reads only the salted scrypt hash in Neon.
    await sql`CREATE TABLE IF NOT EXISTS admin_credentials (id SMALLINT PRIMARY KEY CHECK (id = 1), password_hash TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`;

    if (route === 'session' && method === 'GET') {
      const session = await getSession(sql, req);
      if (!session) return res.json({ user: null });
      if (session.role !== 'admin') return res.json({ user: null });
      return res.json({ user: { role: 'admin', name: 'Kenan Ovalı' } });
    }

    if (route === 'logout' && method === 'POST') {
      const value = cookie(req);
      if (value) await sql`DELETE FROM sessions WHERE token_hash=${digest(decodeURIComponent(value))}`;
      res.setHeader('Set-Cookie', 'ukulele_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Secure');
      return res.json({ ok: true });
    }

    if (route === 'admin/login' && method === 'POST') {
      const password = typeof body.password === 'string' ? body.password : '';
      if (!password || password.length > 200) return jsonError(res, 400, 'Şifreyi kontrol et.');
      const [credential] = await sql`SELECT password_hash AS hash FROM admin_credentials WHERE id=1`;
      if (!credential) {
        const initialPassword = process.env.ADMIN_INITIAL_PASSWORD || '';
        const submitted = Buffer.from(password);
        const configured = Buffer.from(initialPassword);
        if (!initialPassword || submitted.length !== configured.length || !timingSafeEqual(submitted, configured)) {
          return jsonError(res, 503, 'İlk yönetici girişi henüz yapılandırılmamış. Vercel ortam değişkeni ADMIN_INITIAL_PASSWORD ayarlanmalı.');
        }
        const passwordHash = await hashPassword(password);
        await sql`INSERT INTO admin_credentials(id, password_hash) VALUES (1, ${passwordHash}) ON CONFLICT (id) DO NOTHING`;
        const [saved] = await sql`SELECT password_hash AS hash FROM admin_credentials WHERE id=1`;
        if (!saved || !(await verifyPassword(password, String(saved.hash)))) return jsonError(res, 401, 'Yönetici şifresi doğrulanamadı.');
      } else if (!(await verifyPassword(password, String(credential.hash)))) {
        return jsonError(res, 401, 'Şifre doğru değil.');
      }
      await issueSession(sql, req, res);
      return res.json({ ok: true });
    }

    if (route === 'admin/institutions' || route.startsWith('admin/institutions/')) {
      const session = await getSession(sql, req);
      if (!session || session.role !== 'admin') return jsonError(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const institutionId = route.startsWith('admin/institutions/') ? decodeURIComponent(route.slice('admin/institutions/'.length)) : '';
      if (!institutionId && method === 'GET') return await adminInstitutions(sql, res);

      if (!institutionId && method === 'POST') {
        const name = text(body.name); const teacherLimit = integer(body.teacherLimit); const studentLimit = integer(body.studentLimit);
        if (name.length < 2 || name.length > 120 || teacherLimit < 1 || teacherLimit > 10_000 || studentLimit < 1 || studentLimit > CAPACITY) return jsonError(res, 400, 'Kurum adı ve kontenjanları kontrol et.');
        const [totals] = await sql`SELECT COALESCE(sum(student_limit),0)::int AS allocated FROM institutions WHERE active`;
        if (Number(totals?.allocated || 0) + studentLimit > CAPACITY) return jsonError(res, 400, 'Platform kapasitesi 50.000 öğrencidir; ayrılan toplam kapasite bu sınırı aşamaz.');
        const institutionId = id();
        const codes = Array.from({ length: teacherLimit }, code);
        await sql`INSERT INTO institutions(id,name,teacher_limit,student_limit,teacher_code) VALUES (${institutionId},${name},${teacherLimit},${studentLimit},${codes[0]})`;
        for (const value of codes) await sql`INSERT INTO teacher_access_codes(id,code,institution_id) VALUES (${id()},${value},${institutionId})`;
        res.status(201).json({ ok: true }); return;
      }

      if (institutionId && method === 'PUT') {
        const name = text(body.name); const teacherLimit = integer(body.teacherLimit); const studentLimit = integer(body.studentLimit);
        if (name.length < 2 || name.length > 120 || teacherLimit < 1 || teacherLimit > 10_000 || studentLimit < 1 || studentLimit > CAPACITY) return jsonError(res, 400, 'Kurum adı ve kontenjanları kontrol et.');
        const [current] = await sql`SELECT id FROM institutions WHERE id=${institutionId}`;
        if (!current) return jsonError(res, 404, 'Kurum bulunamadı.');
        const [counts] = await sql`SELECT (SELECT count(*)::int FROM teachers WHERE institution_id=${institutionId}) AS teachers, (SELECT count(*)::int FROM student_codes WHERE institution_id=${institutionId}) AS codes, (SELECT COALESCE(sum(student_limit),0)::int FROM institutions WHERE active AND id<>${institutionId}) AS others`;
        if (teacherLimit < Number(counts.teachers) || studentLimit < Number(counts.codes)) return jsonError(res, 400, 'Kontenjan kayıtlı öğretmen veya ayrılmış öğrenci kodu sayısından düşük olamaz.');
        if (Number(counts.others) + studentLimit > CAPACITY) return jsonError(res, 400, 'Platform kapasitesi 50.000 öğrencidir; ayrılan toplam kapasite bu sınırı aşamaz.');
        await sql`UPDATE institutions SET name=${name},teacher_limit=${teacherLimit},student_limit=${studentLimit} WHERE id=${institutionId}`;
        const existing = await sql`SELECT id,teacher_id AS "teacherId" FROM teacher_access_codes WHERE institution_id=${institutionId} ORDER BY created_at`;
        const assigned = existing.filter((item: any) => item.teacherId).length;
        if (teacherLimit < assigned) return jsonError(res, 400, 'Öğretmen kontenjanı kayıtlı öğretmen sayısından düşük olamaz.');
        if (teacherLimit < existing.length) {
          const unused = existing.filter((item: any) => !item.teacherId).slice(0, existing.length - teacherLimit);
          for (const item of unused as Array<{ id: string }>) await sql`DELETE FROM teacher_access_codes WHERE id=${item.id}`;
        } else {
          for (let index = existing.length; index < teacherLimit; index++) await sql`INSERT INTO teacher_access_codes(id,code,institution_id) VALUES (${id()},${code()},${institutionId})`;
        }
        res.json({ ok: true }); return;
      }

      if (institutionId && method === 'DELETE') {
        const [current] = await sql`SELECT id FROM institutions WHERE id=${institutionId}`;
        if (!current) return jsonError(res, 404, 'Kurum bulunamadı.');
        await sql`DELETE FROM sessions WHERE user_id IN (SELECT id FROM teachers WHERE institution_id=${institutionId}) OR user_id IN (SELECT id FROM students WHERE institution_id=${institutionId})`;
        await sql`DELETE FROM teacher_approvals WHERE student_progress_id IN (SELECT p.id FROM student_progress p JOIN students s ON s.id=p.student_id WHERE s.institution_id=${institutionId})`;
        await sql`DELETE FROM student_progress WHERE student_id IN (SELECT id FROM students WHERE institution_id=${institutionId})`;
        await sql`DELETE FROM student_codes WHERE institution_id=${institutionId}`;
        await sql`DELETE FROM students WHERE institution_id=${institutionId}`;
        await sql`DELETE FROM classrooms WHERE institution_id=${institutionId}`;
        await sql`DELETE FROM teacher_access_codes WHERE institution_id=${institutionId}`;
        await sql`DELETE FROM teachers WHERE institution_id=${institutionId}`;
        await sql`DELETE FROM institutions WHERE id=${institutionId}`;
        res.json({ ok: true }); return;
      }
    }

    return jsonError(res, 404, 'İstenen işlem bulunamadı.');
  } catch (error) {
    console.error('Ukulele API request failed', error);
    return jsonError(res, 500, 'İşlem tamamlanamadı. Veritabanı bağlantısını ve şemayı kontrol et.');
  }
}

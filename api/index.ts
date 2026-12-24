import { createHash, randomBytes, randomInt, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { neon } from '@neondatabase/serverless';

const scrypt = promisify(scryptCallback);
const CAPACITY = 50_000;
type Request = { method?: string; url?: string; headers: Record<string, string | string[] | undefined>; body?: unknown };
type Response = { status(code: number): Response; json(value: unknown): void; setHeader(name: string, value: string): void; end(): void };
type Session = { role: 'admin' | 'teacher' | 'student'; userId: string };
type Person = { firstName: string; lastName: string; code: string };

const id = () => randomBytes(16).toString('hex');
const digest = (value: string) => createHash('sha256').update(value).digest('hex');
const makeCode = () => String(randomInt(10_000_000, 100_000_000));
const bodyObject = (value: unknown): Record<string, unknown> => value && typeof value === 'object' ? value as Record<string, unknown> : {};
const str = (value: unknown) => typeof value === 'string' ? value.trim() : '';
const int = (value: unknown) => typeof value === 'number' && Number.isInteger(value) ? value : NaN;
const cookie = (req: Request) => String(req.headers.cookie || '').split(';').map((part) => part.trim()).find((part) => part.startsWith('ukulele_session='))?.slice('ukulele_session='.length);
const error = (res: Response, status: number, message: string) => res.status(status).json({ error: message });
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

async function ensureSchema(sql: any) {
  await sql`CREATE TABLE IF NOT EXISTS institutions (id TEXT PRIMARY KEY, name TEXT NOT NULL, teacher_limit INTEGER NOT NULL, student_limit INTEGER NOT NULL, teacher_code TEXT NOT NULL UNIQUE CHECK(length(teacher_code)=8), active BOOLEAN NOT NULL DEFAULT TRUE, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
  await sql`CREATE TABLE IF NOT EXISTS teachers (id TEXT PRIMARY KEY, institution_id TEXT NOT NULL REFERENCES institutions(id), first_name TEXT NOT NULL, last_name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(institution_id, first_name, last_name))`;
  await sql`CREATE TABLE IF NOT EXISTS teacher_access_codes (id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE CHECK(length(code)=8), institution_id TEXT NOT NULL REFERENCES institutions(id), teacher_id TEXT UNIQUE REFERENCES teachers(id) ON DELETE SET NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
  await sql`CREATE TABLE IF NOT EXISTS classrooms (id TEXT PRIMARY KEY, teacher_id TEXT NOT NULL REFERENCES teachers(id), institution_id TEXT NOT NULL REFERENCES institutions(id), name TEXT NOT NULL, student_limit INTEGER NOT NULL CHECK(student_limit>0), created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
  await sql`CREATE TABLE IF NOT EXISTS students (id TEXT PRIMARY KEY, student_code_id TEXT NOT NULL UNIQUE, classroom_id TEXT NOT NULL REFERENCES classrooms(id), institution_id TEXT NOT NULL REFERENCES institutions(id), first_name TEXT NOT NULL, last_name TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
  await sql`CREATE TABLE IF NOT EXISTS student_codes (id TEXT PRIMARY KEY, code TEXT NOT NULL UNIQUE CHECK(length(code)=8), classroom_id TEXT NOT NULL REFERENCES classrooms(id), institution_id TEXT NOT NULL REFERENCES institutions(id), student_id TEXT UNIQUE REFERENCES students(id) ON DELETE SET NULL, status TEXT NOT NULL DEFAULT 'unused' CHECK(status IN ('unused','active')), created_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
  await sql`CREATE TABLE IF NOT EXISTS modules (id TEXT PRIMARY KEY, title TEXT NOT NULL, position INTEGER NOT NULL UNIQUE)`;
  await sql`CREATE TABLE IF NOT EXISTS student_progress (id TEXT PRIMARY KEY, student_id TEXT NOT NULL REFERENCES students(id), module_id TEXT NOT NULL REFERENCES modules(id), status TEXT NOT NULL DEFAULT 'locked' CHECK(status IN ('locked','available','student_completed','teacher_approved')), updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(student_id,module_id))`;
  await sql`CREATE TABLE IF NOT EXISTS teacher_approvals (id TEXT PRIMARY KEY, student_progress_id TEXT NOT NULL REFERENCES student_progress(id), teacher_id TEXT NOT NULL REFERENCES teachers(id), approved_at TIMESTAMPTZ NOT NULL DEFAULT now(), UNIQUE(student_progress_id))`;
  await sql`CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('admin','teacher','student')), user_id TEXT NOT NULL, expires_at BIGINT NOT NULL)`;
  await sql`CREATE TABLE IF NOT EXISTS admin_credentials (id SMALLINT PRIMARY KEY CHECK(id=1), password_hash TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
  await sql`CREATE INDEX IF NOT EXISTS idx_classroom_teacher ON classrooms(teacher_id)`;
  await sql`CREATE INDEX IF NOT EXISTS idx_codes_classroom ON student_codes(classroom_id)`;
  await sql`CREATE INDEX IF NOT EXISTS idx_progress_student ON student_progress(student_id)`;
}

async function getSession(sql: any, req: Request): Promise<Session | null> {
  const value = cookie(req);
  if (!value) return null;
  const token = decodeURIComponent(value);
  const rows = await sql`SELECT role, user_id AS "userId" FROM sessions WHERE token_hash=${digest(token)} AND expires_at>${Date.now()} LIMIT 1`;
  return (rows as Session[])[0] || null;
}

async function requireRole(sql: any, req: Request, role: Session['role']): Promise<Session | null> {
  const session = await getSession(sql, req);
  return session?.role === role ? session : null;
}

async function issueSession(sql: any, req: Request, res: Response, role: Session['role'], userId: string, remember = true) {
  const token = randomBytes(32).toString('base64url');
  const maxAge = (remember ? 30 * 86400 : 12 * 3600) * 1000;
  await sql`INSERT INTO sessions(token_hash,role,user_id,expires_at) VALUES(${digest(token)},${role},${userId},${Date.now() + maxAge})`;
  const forwardedProto = req.headers['x-forwarded-proto'];
  const secure = String(forwardedProto || '').includes('https') ? '; Secure' : '';
  res.setHeader('Set-Cookie', `ukulele_session=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(maxAge / 1000)}${secure}`);
}

function parsePerson(body: Record<string, unknown>): Person | null {
  const firstName = str(body.firstName);
  const lastName = str(body.lastName);
  const code = str(body.code);
  return firstName.length >= 1 && firstName.length <= 60 && lastName.length >= 1 && lastName.length <= 60 && /^\d{8}$/.test(code)
    ? { firstName, lastName, code } : null;
}

async function adminInstitutions(sql: any, res: Response) {
  const [totals] = await sql`SELECT COALESCE(sum(student_limit) FILTER (WHERE active),0)::int AS allocated,(SELECT count(*)::int FROM students) AS used FROM institutions`;
  const institutions = await sql`SELECT i.id,i.name,i.teacher_limit AS "teacherLimit",i.student_limit AS "studentLimit",(SELECT count(*)::int FROM teachers t WHERE t.institution_id=i.id) AS "teacherCount",(SELECT count(*)::int FROM students s WHERE s.institution_id=i.id) AS "studentCount" FROM institutions i ORDER BY i.created_at DESC`;
  for (const institution of institutions as Array<Record<string, unknown>>) {
    institution.teacherCodes = await sql`SELECT code,teacher_id AS "teacherId" FROM teacher_access_codes WHERE institution_id=${institution.id} ORDER BY created_at`;
  }
  res.json({ capacity: { total: CAPACITY, allocated: Number(totals?.allocated || 0), used: Number(totals?.used || 0) }, institutions });
}

async function uniqueCode(sql: any, table: 'teacher_access_codes' | 'student_codes') {
  for (let attempt = 0; attempt < 50; attempt++) {
    const value = makeCode();
    const [found] = await sql`SELECT 1 FROM teacher_access_codes WHERE code=${value} UNION ALL SELECT 1 FROM student_codes WHERE code=${value} LIMIT 1`;
    if (!found) return value;
  }
  throw new Error(`${table === 'teacher_access_codes' ? 'Öğretmen' : 'Öğrenci'} kodu üretilemedi. Tekrar dene.`);
}

async function teacherLogin(sql: any, req: Request, res: Response, body: Record<string, unknown>) {
  const person = parsePerson(body);
  if (!person) return error(res, 400, 'Ad, soyad ve 8 haneli öğretmen kodunu kontrol et.');
  const [access] = await sql`SELECT tac.id,tac.teacher_id AS "teacherId",tac.institution_id AS "institutionId",i.active FROM teacher_access_codes tac JOIN institutions i ON i.id=tac.institution_id WHERE tac.code=${person.code}`;
  if (!access || !access.active) return error(res, 401, 'Öğretmen kodu geçersiz veya kurum aktif değil.');
  let teacherId = String(access.teacherId || '');
  if (teacherId) {
    const [teacher] = await sql`SELECT id FROM teachers WHERE id=${teacherId} AND institution_id=${access.institutionId} AND lower(first_name)=lower(${person.firstName}) AND lower(last_name)=lower(${person.lastName})`;
    if (!teacher) return error(res, 401, 'Bu kişisel öğretmen kodu girilen ad ve soyadla eşleşmiyor.');
  } else {
    const [existing] = await sql`SELECT id FROM teachers WHERE institution_id=${access.institutionId} AND lower(first_name)=lower(${person.firstName}) AND lower(last_name)=lower(${person.lastName})`;
    if (existing) {
      const [owned] = await sql`SELECT 1 FROM teacher_access_codes WHERE teacher_id=${existing.id}`;
      if (owned) return error(res, 409, 'Bu öğretmenin zaten kendine ait bir giriş kodu var.');
      teacherId = String(existing.id);
    } else {
      const [counts] = await sql`SELECT count(*)::int AS count,(SELECT teacher_limit FROM institutions WHERE id=${access.institutionId})::int AS "teacherLimit" FROM teachers WHERE institution_id=${access.institutionId}`;
      if (Number(counts.count) >= Number(counts.teacherLimit)) return error(res, 403, 'Bu kurumun öğretmen kontenjanı dolu.');
      teacherId = id();
      await sql`INSERT INTO teachers(id,institution_id,first_name,last_name) VALUES(${teacherId},${access.institutionId},${person.firstName},${person.lastName})`;
    }
    const claimed = await sql`UPDATE teacher_access_codes SET teacher_id=${teacherId} WHERE id=${access.id} AND teacher_id IS NULL RETURNING id`;
    if (!claimed.length) return error(res, 409, 'Bu kod başka bir öğretmene bağlandı.');
  }
  await issueSession(sql, req, res, 'teacher', teacherId, body.remember === true);
  return res.json({ ok: true });
}

export default async function handler(req: Request, res: Response) {
  if (!process.env.DATABASE_URL) return error(res, 503, 'Neon veritabanı bağlantısı yapılandırılmamış.');
  const sql: any = neon(process.env.DATABASE_URL);
  const url = new URL(req.url || '/', 'https://ukulele-ogreniyorum.vercel.app');
  const route = (url.searchParams.get('path') || url.pathname.replace(/^\/api\/?/, '')).replace(/\/$/, '');
  const method = (req.method || 'GET').toUpperCase();
  const body = bodyObject(req.body);

  try {
    await ensureSchema(sql);

    if (route === 'session' && method === 'GET') {
      const session = await getSession(sql, req);
      if (!session) return res.json({ user: null });
      if (session.role === 'admin') return res.json({ user: { role: 'admin', name: 'Kenan Ovalı' } });
      if (session.role === 'teacher') {
        const [teacher] = await sql`SELECT t.id,t.first_name AS "firstName",t.last_name AS "lastName",i.name AS institution FROM teachers t JOIN institutions i ON i.id=t.institution_id WHERE t.id=${session.userId}`;
        return res.json({ user: teacher ? { role: 'teacher', ...teacher } : null });
      }
      const [student] = await sql`SELECT s.id,s.first_name AS "firstName",s.last_name AS "lastName",c.name AS classroom,i.name AS institution FROM students s JOIN classrooms c ON c.id=s.classroom_id JOIN institutions i ON i.id=s.institution_id WHERE s.id=${session.userId}`;
      return res.json({ user: student ? { role: 'student', ...student } : null });
    }

    if (route === 'logout' && method === 'POST') {
      const value = cookie(req);
      if (value) await sql`DELETE FROM sessions WHERE token_hash=${digest(decodeURIComponent(value))}`;
      res.setHeader('Set-Cookie', 'ukulele_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Secure');
      return res.json({ ok: true });
    }

    if (route === 'admin/login' && method === 'POST') {
      const password = typeof body.password === 'string' ? body.password : '';
      if (!password || password.length > 200) return error(res, 400, 'Şifreyi kontrol et.');
      const [credential] = await sql`SELECT password_hash AS hash FROM admin_credentials WHERE id=1`;
      if (!credential) {
        const initialPassword = process.env.ADMIN_INITIAL_PASSWORD || '';
        const submitted = Buffer.from(password);
        const configured = Buffer.from(initialPassword);
        if (!initialPassword || submitted.length !== configured.length || !timingSafeEqual(submitted, configured)) return error(res, 503, 'İlk yönetici şifresi doğrulanamadı. Vercel Production ortam değişkeni ADMIN_INITIAL_PASSWORD değerini kontrol et.');
        const passwordHash = await hashPassword(password);
        await sql`INSERT INTO admin_credentials(id,password_hash) VALUES(1,${passwordHash}) ON CONFLICT(id) DO NOTHING`;
        const [saved] = await sql`SELECT password_hash AS hash FROM admin_credentials WHERE id=1`;
        if (!saved || !(await verifyPassword(password, String(saved.hash)))) return error(res, 401, 'Yönetici şifresi doğrulanamadı.');
      } else if (!(await verifyPassword(password, String(credential.hash)))) return error(res, 401, 'Şifre doğru değil.');
      await issueSession(sql, req, res, 'admin', 'kenan-ovali', true);
      return res.json({ ok: true });
    }

    if (route === 'admin/institutions' || route.startsWith('admin/institutions/')) {
      const session = await requireRole(sql, req, 'admin');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const institutionId = route.startsWith('admin/institutions/') ? decodeURIComponent(route.slice('admin/institutions/'.length)) : '';
      if (!institutionId && method === 'GET') return await adminInstitutions(sql, res);
      if (!institutionId && method === 'POST') {
        const name = str(body.name); const teacherLimit = int(body.teacherLimit); const studentLimit = int(body.studentLimit);
        if (name.length < 2 || name.length > 120 || teacherLimit < 1 || teacherLimit > 10_000 || studentLimit < 1 || studentLimit > CAPACITY) return error(res, 400, 'Kurum adı ve kontenjanları kontrol et.');
        const [totals] = await sql`SELECT COALESCE(sum(student_limit),0)::int AS allocated FROM institutions WHERE active`;
        if (Number(totals?.allocated || 0) + studentLimit > CAPACITY) return error(res, 400, 'Platform kapasitesi 50.000 öğrencidir; ayrılan toplam kapasite bu sınırı aşamaz.');
        const institutionId = id();
        const codes = new Set<string>();
        while (codes.size < teacherLimit) codes.add(await uniqueCode(sql, 'teacher_access_codes'));
        const values = Array.from(codes);
        await sql.transaction((tx: any) => [
          tx`INSERT INTO institutions(id,name,teacher_limit,student_limit,teacher_code) VALUES(${institutionId},${name},${teacherLimit},${studentLimit},${values[0]})`,
          ...values.map((value) => tx`INSERT INTO teacher_access_codes(id,code,institution_id) VALUES(${id()},${value},${institutionId})`),
        ]);
        return res.status(201).json({ ok: true });
      }
      if (institutionId && method === 'PUT') {
        const name = str(body.name); const teacherLimit = int(body.teacherLimit); const studentLimit = int(body.studentLimit);
        if (name.length < 2 || name.length > 120 || teacherLimit < 1 || teacherLimit > 10_000 || studentLimit < 1 || studentLimit > CAPACITY) return error(res, 400, 'Kurum adı ve kontenjanları kontrol et.');
        const [current] = await sql`SELECT id FROM institutions WHERE id=${institutionId}`;
        if (!current) return error(res, 404, 'Kurum bulunamadı.');
        const [counts] = await sql`SELECT (SELECT count(*)::int FROM teachers WHERE institution_id=${institutionId}) AS teachers,(SELECT count(*)::int FROM student_codes WHERE institution_id=${institutionId}) AS codes,(SELECT COALESCE(sum(student_limit),0)::int FROM institutions WHERE active AND id<>${institutionId}) AS others`;
        const existing = await sql`SELECT id,teacher_id AS "teacherId" FROM teacher_access_codes WHERE institution_id=${institutionId} ORDER BY created_at`;
        const assigned = existing.filter((row: any) => row.teacherId).length;
        if (teacherLimit < Number(counts.teachers) || teacherLimit < assigned || studentLimit < Number(counts.codes)) return error(res, 400, 'Kontenjan kayıtlı öğretmen veya ayrılmış öğrenci kodu sayısından düşük olamaz.');
        if (Number(counts.others) + studentLimit > CAPACITY) return error(res, 400, 'Platform kapasitesi 50.000 öğrencidir; ayrılan toplam kapasite bu sınırı aşamaz.');
        const changes: any[] = [sql`UPDATE institutions SET name=${name},teacher_limit=${teacherLimit},student_limit=${studentLimit} WHERE id=${institutionId}`];
        if (teacherLimit < existing.length) {
          const unused = existing.filter((row: any) => !row.teacherId).slice(0, existing.length - teacherLimit);
          for (const row of unused) changes.push(sql`DELETE FROM teacher_access_codes WHERE id=${row.id}`);
        } else {
          for (let index = existing.length; index < teacherLimit; index++) changes.push(sql`INSERT INTO teacher_access_codes(id,code,institution_id) VALUES(${id()},${await uniqueCode(sql, 'teacher_access_codes')},${institutionId})`);
        }
        await sql.transaction(changes);
        return res.json({ ok: true });
      }
      if (institutionId && method === 'DELETE') {
        const [current] = await sql`SELECT id FROM institutions WHERE id=${institutionId}`;
        if (!current) return error(res, 404, 'Kurum bulunamadı.');
        await sql.transaction((tx: any) => [
          tx`DELETE FROM sessions WHERE user_id IN (SELECT id FROM teachers WHERE institution_id=${institutionId}) OR user_id IN (SELECT id FROM students WHERE institution_id=${institutionId})`,
          tx`DELETE FROM teacher_approvals WHERE student_progress_id IN (SELECT p.id FROM student_progress p JOIN students s ON s.id=p.student_id WHERE s.institution_id=${institutionId})`,
          tx`DELETE FROM student_progress WHERE student_id IN (SELECT id FROM students WHERE institution_id=${institutionId})`,
          tx`DELETE FROM students WHERE institution_id=${institutionId}`,
          tx`DELETE FROM student_codes WHERE institution_id=${institutionId}`,
          tx`DELETE FROM classrooms WHERE institution_id=${institutionId}`,
          tx`DELETE FROM teacher_access_codes WHERE institution_id=${institutionId}`,
          tx`DELETE FROM teachers WHERE institution_id=${institutionId}`,
          tx`DELETE FROM institutions WHERE id=${institutionId}`,
        ]);
        return res.json({ ok: true });
      }
    }

    if (route === 'teacher/login' && method === 'POST') return await teacherLogin(sql, req, res, body);

    if (route === 'teacher/classrooms' && method === 'GET') {
      const session = await requireRole(sql, req, 'teacher');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const classrooms = await sql`SELECT c.id,c.name,c.student_limit AS "studentLimit",(SELECT count(*)::int FROM students s WHERE s.classroom_id=c.id) AS "studentCount",(SELECT count(*)::int FROM student_codes sc WHERE sc.classroom_id=c.id AND sc.status='unused') AS "remainingCodes" FROM classrooms c WHERE c.teacher_id=${session.userId} ORDER BY c.created_at DESC`;
      return res.json({ classrooms });
    }
    if (route === 'teacher/classrooms' && method === 'POST') {
      const session = await requireRole(sql, req, 'teacher');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const name = str(body.name); const studentCount = int(body.studentCount);
      if (name.length < 1 || name.length > 80 || studentCount < 1 || studentCount > 100) return error(res, 400, 'Sınıf adı ve öğrenci sayısını kontrol et.');
      const [teacher] = await sql`SELECT institution_id AS "institutionId" FROM teachers WHERE id=${session.userId}`;
      if (!teacher) return error(res, 401, 'Öğretmen hesabı bulunamadı.');
      const [institution] = await sql`SELECT student_limit AS "studentLimit" FROM institutions WHERE id=${teacher.institutionId} AND active`;
      const [reserved] = await sql`SELECT count(*)::int AS count FROM student_codes WHERE institution_id=${teacher.institutionId}`;
      if (!institution || Number(reserved.count) + studentCount > Number(institution.studentLimit)) return error(res, 403, 'Kurum öğrenci kontenjanı yetersiz.');
      const classroomId = id();
      const codes: string[] = [];
      for (let index = 0; index < studentCount; index++) codes.push(await uniqueCode(sql, 'student_codes'));
      await sql.transaction((tx: any) => [
        tx`INSERT INTO classrooms(id,teacher_id,institution_id,name,student_limit) VALUES(${classroomId},${session.userId},${teacher.institutionId},${name},${studentCount})`,
        ...codes.map((value) => tx`INSERT INTO student_codes(id,code,classroom_id,institution_id) VALUES(${id()},${value},${classroomId},${teacher.institutionId})`),
      ]);
      return res.status(201).json({ ok: true, id: classroomId });
    }

    const classroomMatch = route.match(/^teacher\/classrooms\/([^/]+)(?:\/codes)?$/);
    if (classroomMatch && route.endsWith('/codes') && method === 'POST') {
      const session = await requireRole(sql, req, 'teacher');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const count = int(body.count);
      if (count < 1 || count > 100) return error(res, 400, 'Eklenecek kod sayısını kontrol et.');
      const classroomId = decodeURIComponent(classroomMatch[1]);
      const [classroom] = await sql`SELECT id,institution_id AS "institutionId" FROM classrooms WHERE id=${classroomId} AND teacher_id=${session.userId}`;
      if (!classroom) return error(res, 404, 'Sınıf bulunamadı.');
      const [institution] = await sql`SELECT student_limit AS "studentLimit" FROM institutions WHERE id=${classroom.institutionId} AND active`;
      const [reserved] = await sql`SELECT count(*)::int AS count FROM student_codes WHERE institution_id=${classroom.institutionId}`;
      if (!institution || Number(reserved.count) + count > Number(institution.studentLimit)) return error(res, 403, 'Kurumda yeni öğrenci kodları için yeterli kontenjan yok.');
      const codes: string[] = [];
      for (let index = 0; index < count; index++) codes.push(await uniqueCode(sql, 'student_codes'));
      await sql.transaction((tx: any) => [
        tx`UPDATE classrooms SET student_limit=student_limit+${count} WHERE id=${classroomId}`,
        ...codes.map((value) => tx`INSERT INTO student_codes(id,code,classroom_id,institution_id) VALUES(${id()},${value},${classroomId},${classroom.institutionId})`),
      ]);
      return res.status(201).json({ ok: true });
    }
    if (classroomMatch && !route.endsWith('/codes') && method === 'GET') {
      const session = await requireRole(sql, req, 'teacher');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const classroomId = decodeURIComponent(classroomMatch[1]);
      const [classroom] = await sql`SELECT id,name,student_limit AS "studentLimit" FROM classrooms WHERE id=${classroomId} AND teacher_id=${session.userId}`;
      if (!classroom) return error(res, 404, 'Sınıf bulunamadı.');
      const codes = await sql`SELECT sc.id,sc.code,sc.status,s.first_name AS "firstName",s.last_name AS "lastName" FROM student_codes sc LEFT JOIN students s ON s.id=sc.student_id WHERE sc.classroom_id=${classroomId} ORDER BY sc.created_at`;
      return res.json({ classroom, codes });
    }

    if (route === 'student/access' && method === 'POST') {
      const studentCode = str(body.code);
      const firstName = str(body.firstName); const lastName = str(body.lastName);
      if (!/^\d{8}$/.test(studentCode) || (firstName && (firstName.length > 60)) || (lastName && lastName.length > 60)) return error(res, 400, 'Öğrenci kodunu ve ad soyadı kontrol et.');
      const [row] = await sql`SELECT sc.id,sc.status,sc.student_id AS "studentId",sc.classroom_id AS "classroomId",sc.institution_id AS "institutionId",i.active FROM student_codes sc JOIN institutions i ON i.id=sc.institution_id WHERE sc.code=${studentCode}`;
      if (!row || !row.active) return error(res, 401, 'Öğrenci kodu geçersiz veya kurum aktif değil.');
      if (row.status === 'unused') {
        if (!firstName || !lastName) return res.json({ needsRegistration: true });
        const studentId = id();
        const modules = await sql`SELECT id FROM modules ORDER BY position`;
        await sql.transaction((tx: any) => [
          tx`INSERT INTO students(id,student_code_id,classroom_id,institution_id,first_name,last_name) VALUES(${studentId},${row.id},${row.classroomId},${row.institutionId},${firstName},${lastName})`,
          tx`UPDATE student_codes SET status='active',student_id=${studentId} WHERE id=${row.id} AND status='unused'`,
          ...modules.map((module: { id: string }, index: number) => tx`INSERT INTO student_progress(id,student_id,module_id,status) VALUES(${id()},${studentId},${module.id},${index === 0 ? 'available' : 'locked'})`),
        ]);
        await issueSession(sql, req, res, 'student', studentId, body.remember === true);
        return res.json({ ok: true });
      }
      if (!row.studentId) return error(res, 409, 'Bu öğrenci kodu kullanım durumu tutarsız. Yönetici desteği gerekli.');
      await issueSession(sql, req, res, 'student', String(row.studentId), body.remember === true);
      return res.json({ ok: true });
    }

    if (route === 'student/dashboard' && method === 'GET') {
      const session = await requireRole(sql, req, 'student');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const progress = await sql`SELECT m.id,m.title,m.position,p.status,p.id AS "progressId" FROM student_progress p JOIN modules m ON m.id=p.module_id WHERE p.student_id=${session.userId} ORDER BY m.position`;
      return res.json({ progress });
    }

    if (route === 'teacher/pending' && method === 'GET') {
      const session = await requireRole(sql, req, 'teacher');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const items = await sql`SELECT p.id AS "progressId",s.first_name AS "firstName",s.last_name AS "lastName",c.name AS classroom,m.title AS module FROM student_progress p JOIN students s ON s.id=p.student_id JOIN classrooms c ON c.id=s.classroom_id JOIN modules m ON m.id=p.module_id WHERE p.status='student_completed' AND c.teacher_id=${session.userId}`;
      return res.json({ items });
    }

    const approvalMatch = route.match(/^teacher\/approve\/([^/]+)$/);
    if (approvalMatch && method === 'POST') {
      const session = await requireRole(sql, req, 'teacher');
      if (!session) return error(res, 401, 'Oturumun sona ermiş. Yeniden giriş yap.');
      const progressId = decodeURIComponent(approvalMatch[1]);
      const [progress] = await sql`SELECT p.id,p.student_id AS "studentId" FROM student_progress p JOIN students s ON s.id=p.student_id JOIN classrooms c ON c.id=s.classroom_id WHERE p.id=${progressId} AND c.teacher_id=${session.userId} AND p.status='student_completed'`;
      if (!progress) return error(res, 404, 'Onay bekleyen ilerleme bulunamadı.');
      await sql.transaction((tx: any) => [
        tx`UPDATE student_progress SET status='teacher_approved',updated_at=now() WHERE id=${progressId}`,
        tx`INSERT INTO teacher_approvals(id,student_progress_id,teacher_id) VALUES(${id()},${progressId},${session.userId}) ON CONFLICT(student_progress_id) DO NOTHING`,
        tx`UPDATE student_progress SET status='available',updated_at=now() WHERE id=(SELECT p.id FROM student_progress p JOIN modules m ON m.id=p.module_id WHERE p.student_id=${progress.studentId} AND p.status='locked' ORDER BY m.position LIMIT 1)`,
      ]);
      return res.json({ ok: true });
    }

    return error(res, 404, 'İstenen işlem bulunamadı.');
  } catch (cause) {
    console.error('Ukulele API request failed', { route, method, cause });
    return error(res, 500, 'İşlem tamamlanamadı. Lütfen tekrar dene; sorun sürerse veritabanı yapılandırmasını kontrol et.');
  }
}

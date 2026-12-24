# Ukulele Öğreniyorum

Çocuklar ve sınıf kullanımı için responsive ukulele öğrenme uygulamasının ilk altyapısı.

## Başlangıç

Node.js 22.13 veya üzeri gereklidir. Paket yöneticisi pnpm ile:

```powershell
pnpm install
pnpm dev
```

Web uygulaması Vite adresinde, API `http://localhost:3001` adresinde çalışır. SQLite verisi `data/ukulele.sqlite` dosyasına yazılır; başka bir konum için `DATA_DIR` tanımlanabilir.

## Yönetici hesabı

Canlı Vercel API'si Neon Postgres kullanır. `DATABASE_URL` değerini Vercel Production ortamına ekleyin. İlk yönetici girişi için `ADMIN_INITIAL_PASSWORD` değerini de geçici olarak Production ortamına girin. İlk başarılı girişte parola için rastgele salt içeren scrypt hash'i Neon'daki `admin_credentials` tablosuna yazılır; sonraki girişler hash'i Neon'dan doğrular. İlk girişten sonra `ADMIN_INITIAL_PASSWORD` Vercel'den kaldırılmalıdır.

Yerel geliştirmede ham parola kaynak koda veya veritabanına yazılmaz. Scrypt hash üretin:

```powershell
pnpm hash:admin -- "uzun-ve-gizli-parolaniz"
```

Komutun ürettiği `scrypt$...` değerini sunucuyu başlatmadan önce `ADMIN_PASSWORD_HASH` ortam değişkenine koyun. Geliştirme ortamında PowerShell örneği:

```powershell
$env:ADMIN_PASSWORD_HASH = "scrypt$..."
pnpm dev
```

Yönetici adı Kenan Ovalı olarak gösterilir. Varsayılan veya gömülü parola yoktur.

## Öğrenci kapasitesi

Platformun toplam başlangıç kapasitesi 50.000 öğrencidir. Kurum oluştururken verilen öğrenci kontenjanlarının toplamı sunucu tarafında 50.000'i aşamaz. Sınıf kodları bu kontenjanı rezerve eder; kayıt olan öğrenciler ayrıca sayılır ve yönetici panelinde ayrılan, kullanılan ve kalan kapasite görüntülenir.

Kurum oluşturulunca öğretmen kontenjanı kadar benzersiz 8 haneli öğretmen kodu oluşturulur. Her kod tek bir öğretmen hesabına bağlanır ve kurum kartında ayrı ayrı listelenir; kontenjan artırıldığında ek kod üretilir.

## İlk sürümdeki akış

Splash ve ana giriş → yönetici kurum oluşturma → öğretmen koduyla giriş → sınıf ve tekil öğrenci kodları → öğrenci ilk kaydı ve sonraki giriş → öğrenci paneli.

SQLite tabloları `institutions`, `teachers`, `classrooms`, `student_codes`, `students`, `modules`, `student_progress` ve `teacher_approvals` ilişkilerini taşır. Kodlarda benzersiz kısıtlar, sunucu oturumu, scrypt parola doğrulaması, temel rate limit ve rol/sınıf erişim kontrolleri uygulanır. Veritabanı erişimi Node.js'in yerleşik SQLite API'sini kullanır.

## Kontroller

```powershell
pnpm typecheck
pnpm lint
pnpm build
```

İlk aşamada eğitim modülleri ve ders içerikleri eklenmedi; ilerleme tabloları sonraki aşamalar için hazırdır.


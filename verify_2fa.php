<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/doc_functions.php';
require_login();

$errors = [];
$shareUrl = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $docPassword = (string) ($_POST['doc_password'] ?? '');
        $confirmPw   = (string) ($_POST['doc_password_confirm'] ?? '');
        $expiresDays = (int) ($_POST['expires_days'] ?? 0);

        if (!isset($_FILES['document']) || $_FILES['document']['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'Silakan pilih file terlebih dahulu.';
        }

        if (strlen($docPassword) < 8) {
            $errors[] = 'Password dokumen minimal 8 karakter.';
        }
        if ($docPassword !== $confirmPw) {
            $errors[] = 'Konfirmasi password dokumen tidak cocok.';
        }

        if (empty($errors)) {
            $fileErrors = validate_uploaded_file($_FILES['document']);
            $errors = array_merge($errors, $fileErrors);
        }

        if (empty($errors)) {
            try {
                $expiresAt = $expiresDays > 0
                    ? date('Y-m-d H:i:s', strtotime("+{$expiresDays} days"))
                    : null;

                $token = store_encrypted_document(
                    $pdo,
                    (int) $_SESSION['user_id'],
                    $_FILES['document'],
                    $docPassword,
                    $expiresAt
                );

                $scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
                $shareUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']) . '/share.php?token=' . $token;
            } catch (Throwable $e) {
                error_log('Upload error: ' . $e->getMessage());
                $errors[] = 'Terjadi kesalahan saat memproses file. Silakan coba lagi.';
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Bagikan Dokumen Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:400px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem;margin-bottom:.3rem}
  p.sub{color:#94a3b8;font-size:.8rem;margin-top:0}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:1rem}
  input,select{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.4rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#1d4ed8}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.8rem;border-radius:6px;margin-top:1rem;font-size:.85rem;word-break:break-all}
  .nav{margin-top:1.2rem;text-align:center}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Bagikan Dokumen Terenkripsi</h1>
    <p class="sub">File dienkripsi AES-256-GCM. Hanya yang tahu password bisa membukanya.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($shareUrl): ?>
      <div class="ok">
        ✅ Berhasil! Bagikan link ini ke penerima:<br><br>
        <code><?= htmlspecialchars($shareUrl) ?></code><br><br>
        Jangan lupa beri tahu password dokumennya lewat jalur terpisah (misal WhatsApp/telepon), <b>jangan di kirim di pesan yang sama dengan link</b>.
      </div>
    <?php else: ?>
      <form method="POST" enctype="multipart/form-data" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="document">Pilih File (PDF / DOC / DOCX, maks <?= MAX_UPLOAD_SIZE / 1024 / 1024 ?>MB)</label>
        <input type="file" id="document" name="document" accept=".pdf,.doc,.docx" required>

        <label for="doc_password">Password Dokumen</label>
        <input type="password" id="doc_password" name="doc_password" minlength="8" required>

        <label for="doc_password_confirm">Konfirmasi Password</label>
        <input type="password" id="doc_password_confirm" name="doc_password_confirm" minlength="8" required>

        <label for="expires_days">Kedaluwarsa Otomatis (opsional)</label>
        <select id="expires_days" name="expires_days">
          <option value="0">Tidak ada batas waktu</option>
          <option value="1">1 hari</option>
          <option value="7">7 hari</option>
          <option value="30">30 hari</option>
        </select>

        <button type="submit">Enkripsi &amp; Bagikan</button>
      </form>
    <?php endif; ?>

    <div class="nav">
      <a href="my_documents.php">📂 Dokumen Saya</a> &nbsp;•&nbsp; <a href="dashboard.php">← Dashboard</a>
    </div>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>

<?php
require_once __DIR__ . '/functions_2fa.php';

if (empty($_SESSION['pending_2fa_user_id'])) {
    header('Location: login.php');
    exit;
}

$userId = (int) $_SESSION['pending_2fa_user_id'];
$errors = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_2fa_rate_limited($pdo, $userId)) {
        // Terlalu banyak percobaan -> paksa ulang dari awal (username+password lagi)
        unset($_SESSION['pending_2fa_user_id']);
        $errors[] = 'Terlalu banyak percobaan kode salah. Silakan login ulang dari awal.';
    } else {
        $stmt = $pdo->prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();

        $code = clean_input($_POST['code'] ?? '');
        $secret = $user ? decrypt_totp_secret($user['two_factor_secret']) : null;

        if (!$user || !$secret || !verify_totp($secret, $code)) {
            record_login_attempt($pdo, '2fa_user_' . $userId, false);
            log_activity($pdo, $userId, 'TWO_FA_FAILED');
            $errors[] = 'Kode verifikasi salah atau sudah kedaluwarsa.';
        } else {
            record_login_attempt($pdo, '2fa_user_' . $userId, true);
            log_activity($pdo, $userId, 'TWO_FA_SUCCESS');

            unset($_SESSION['pending_2fa_user_id']);
            session_regenerate_id(true);

            $_SESSION['user_id']  = $user['id'];
            $_SESSION['username'] = $user['username'];
            $_SESSION['role']     = $user['role'];

            $upd = $pdo->prepare('UPDATE users SET last_login_at = NOW(), last_login_ip = :ip WHERE id = :id');
            $upd->execute([':ip' => get_client_ip(), ':id' => $user['id']]);

            header('Location: dashboard.php');
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Verifikasi 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:320px;text-align:center;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem}
  input{width:100%;padding:.7rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:1rem;box-sizing:border-box;text-align:center;font-size:1.4rem;letter-spacing:.4rem}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Verifikasi 2FA</h1>
    <p>Masukkan 6 digit kode dari aplikasi authenticator Anda.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="text" name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="000000">
      <button type="submit">Verifikasi</button>
    </form>
  </div>
</body>
</html>
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       
define('LOCKOUT_DURATION_MIN', 15);
define('RATE_LIMIT_WINDOW_MIN', 10);   
define('RATE_LIMIT_MAX_PER_IP', 20);   
define('SESSION_LIFETIME', 30 * 60);   
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

?>">
<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

// ---- Kredensial database ----
// Sebaiknya ambil dari environment variable, bukan hardcode.
define('DB_HOST', getenv('DB_HOST') ?: '127.0.0.1');
define('DB_NAME', getenv('DB_NAME') ?: 'secure_login_db');
define('DB_USER', getenv('DB_USER') ?: 'db_user');
define('DB_PASS', getenv('DB_PASS') ?: 'ganti_dengan_password_kuat');
define('DB_CHARSET', 'utf8mb4');

// ---- Pengaturan keamanan aplikasi ----
define('MAX_LOGIN_ATTEMPTS', 5);       // maksimal percobaan gagal
define('LOCKOUT_DURATION_MIN', 15);    // menit akun dikunci setelah gagal berulang
define('RATE_LIMIT_WINDOW_MIN', 10);   // jendela waktu untuk hitung percobaan per-IP
define('RATE_LIMIT_MAX_PER_IP', 20);   // batas percobaan login per-IP dalam window
define('SESSION_LIFETIME', 30 * 60);   // auto-logout setelah 30 menit idle
define('PEPPER', getenv('APP_PEPPER') ?: 'GANTI_INI_DENGAN_STRING_RAHASIA_PANJANG_DAN_ACAK');

// ---- Pengaturan fitur dokumen terenkripsi ----
// MASTER_KEY harus 32 byte biner (untuk AES-256), simpan base64 di ENV.
// Generate sekali: php -r "echo base64_encode(random_bytes(32));"
$rawMasterKey = getenv('DOC_MASTER_KEY')
    ? base64_decode(getenv('DOC_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_JUGA_DENGAN_MASTER_KEY_RAHASIA_SERVER', true); // fallback DEV ONLY
define('DOC_MASTER_KEY', $rawMasterKey);

// ---- Master key khusus untuk enkripsi secret 2FA (pisah dari DOC_MASTER_KEY) ----
$rawTotpKey = getenv('TOTP_MASTER_KEY')
    ? base64_decode(getenv('TOTP_MASTER_KEY'))
    : hash('sha256', 'GANTI_INI_DENGAN_MASTER_KEY_2FA_YANG_BEDA_DARI_DOC', true); // fallback DEV ONLY
define('TOTP_MASTER_KEY', $rawTotpKey);

define('STORAGE_DIR', __DIR__ . '/storage');          // folder penyimpanan file terenkripsi
define('MAX_UPLOAD_SIZE', 20 * 1024 * 1024);          // 20 MB
define('DOC_MAX_ATTEMPTS', 5);                        // maksimal percobaan password dokumen
define('DOC_LOCKOUT_MIN', 15);                        // menit dokumen dikunci setelah gagal berulang
define('ALLOWED_DOC_TYPES', [
    'pdf'  => 'application/pdf',
    'doc'  => 'application/msword',
    'docx' => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
]);

// =====================================================
// Hardened session settings — HARUS di-set sebelum session_start()
// =====================================================
ini_set('session.use_strict_mode', '1');       // tolak session ID yang tidak dikenal
ini_set('session.use_only_cookies', '1');      // session ID hanya via cookie, bukan URL
ini_set('session.cookie_httponly', '1');       // cookie tidak bisa diakses JavaScript (anti XSS-theft)
ini_set('session.cookie_samesite', 'Strict');  // anti CSRF lintas situs
ini_set('session.cookie_secure', isset($_SERVER['HTTPS']) ? '1' : '0'); // cookie hanya via HTTPS jika tersedia
ini_set('session.gc_maxlifetime', (string) SESSION_LIFETIME);
session_name('SECUREAPPSESSID'); // ganti nama default PHPSESSID agar tidak mudah dikenali

if (session_status() === PHP_SESSION_NONE) {
    session_start();
}

// ---- Regenerasi session ID berkala (mitigasi session fixation) ----
if (!isset($_SESSION['created_at'])) {
    $_SESSION['created_at'] = time();
} elseif (time() - $_SESSION['created_at'] > 300) { // tiap 5 menit
    session_regenerate_id(true);
    $_SESSION['created_at'] = time();
}

// ---- Auto logout jika idle terlalu lama ----
if (isset($_SESSION['last_activity']) && (time() - $_SESSION['last_activity']) > SESSION_LIFETIME) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?timeout=1');
    exit;
}
$_SESSION['last_activity'] = time();

$currentUaHash = hash('sha256', $_SERVER['HTTP_USER_AGENT'] ?? 'unknown');
if (!isset($_SESSION['ua_hash'])) {
    $_SESSION['ua_hash'] = $currentUaHash;
} elseif (!hash_equals($_SESSION['ua_hash'], $currentUaHash)) {
    $_SESSION = [];
    session_destroy();
    header('Location: login.php?security_alert=1');
    exit;
}

// =====================================================
// Koneksi database via PDO (SELALU pakai prepared statements)
// =====================================================
try {
    $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=' . DB_CHARSET;
    $pdo = new PDO($dsn, DB_USER, DB_PASS, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false, // pakai native prepared statement (anti SQL injection lebih kuat)
    ]);
} catch (PDOException $e) {
    error_log('DB Connection failed: ' . $e->getMessage());
    http_response_code(500);
    die('Terjadi kesalahan pada server. Silakan coba lagi nanti.');
}

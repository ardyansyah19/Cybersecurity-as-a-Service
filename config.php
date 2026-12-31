<?php

require_once __DIR__ . '/functions.php';

const TOTP_STEP   = 30; // detik per time-step, standar industri
const TOTP_DIGITS = 6;

/* =====================================================
 * BASE32 (dibutuhkan RFC 6238 / kompatibilitas app authenticator)
 * ===================================================== */
function base32_encode(string $data): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($data) as $char) {
        $bits .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
    }
    $output = '';
    foreach (str_split($bits, 5) as $chunk) {
        $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
        $output .= $alphabet[bindec($chunk)];
    }
    return $output;
}

function base32_decode(string $b32): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(preg_replace('/[^A-Z2-7]/', '', $b32));
    $bits = '';
    foreach (str_split($b32) as $char) {
        $pos = strpos($alphabet, $char);
        if ($pos === false) {
            continue;
        }
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $output = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $output .= chr(bindec($byte));
        }
    }
    return $output;
}

/* =====================================================
 * GENERATE & VERIFIKASI KODE TOTP
 * ===================================================== */
function generate_totp_secret(): string
{
    return base32_encode(random_bytes(20)); // 160-bit, standar RFC
}

function get_totp_code(string $secretBase32, ?int $timeSlice = null): string
{
    $timeSlice ??= (int) floor(time() / TOTP_STEP);
    $secretKey = base32_decode($secretBase32);
    $time = pack('N*', 0, $timeSlice); // counter 64-bit big-endian (32-bit atas selalu 0)
    $hash = hash_hmac('sha1', $time, $secretKey, true);
    $offset = ord($hash[19]) & 0x0f;
    $truncated =
        ((ord($hash[$offset]) & 0x7f) << 24) |
        ((ord($hash[$offset + 1]) & 0xff) << 16) |
        ((ord($hash[$offset + 2]) & 0xff) << 8) |
        (ord($hash[$offset + 3]) & 0xff);
    $code = $truncated % (10 ** TOTP_DIGITS);
    return str_pad((string) $code, TOTP_DIGITS, '0', STR_PAD_LEFT);
}

/**
 * Verifikasi dengan toleransi ±1 time-step (mengakomodasi jam HP/server
 * yang sedikit tidak sinkron) tanpa membuka jendela brute force terlalu lebar.
 */
function verify_totp(string $secretBase32, string $code, int $window = 1): bool
{
    $code = preg_replace('/\D/', '', $code); // hanya digit
    if (strlen($code) !== TOTP_DIGITS) {
        return false;
    }
    $currentSlice = (int) floor(time() / TOTP_STEP);
    for ($i = -$window; $i <= $window; $i++) {
        if (hash_equals(get_totp_code($secretBase32, $currentSlice + $i), $code)) {
            return true;
        }
    }
    return false;
}

function get_totp_uri(string $secretBase32, string $username, string $issuer = 'SecureLoginApp'): string
{
    return 'otpauth://totp/' . rawurlencode($issuer) . ':' . rawurlencode($username)
        . '?secret=' . $secretBase32
        . '&issuer=' . rawurlencode($issuer)
        . '&algorithm=SHA1&digits=' . TOTP_DIGITS . '&period=' . TOTP_STEP;
}

/* =====================================================
 * ENKRIPSI SECRET 2FA SEBELUM DISIMPAN DI DATABASE
 * ===================================================== */
function encrypt_totp_secret(string $plainSecret): string
{
    $enc = aes_encrypt($plainSecret, TOTP_MASTER_KEY);
    return base64_encode($enc['iv']) . '.' . base64_encode($enc['tag']) . '.' . base64_encode($enc['ciphertext']);
}

function decrypt_totp_secret(string $packed): ?string
{
    $parts = explode('.', $packed);
    if (count($parts) !== 3) {
        return null;
    }
    [$ivB64, $tagB64, $ctB64] = $parts;
    $plain = aes_decrypt(base64_decode($ctB64), TOTP_MASTER_KEY, base64_decode($ivB64), base64_decode($tagB64));
    return $plain === false ? null : $plain;
}

/* =====================================================
 * RATE LIMITING KHUSUS VERIFIKASI KODE 2FA (anti brute force 6-digit)
 * ===================================================== */
function is_2fa_rate_limited(PDO $pdo, int $userId): bool
{
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) AS total FROM login_attempts
         WHERE identifier = :id AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)"
    );
    $stmt->execute([':id' => '2fa_user_' . $userId]);
    return ((int) $stmt->fetch()['total']) >= 8;
}

<?php

require_once __DIR__ . '/functions.php';

const TOTP_STEP   = 30; // detik per time-step, standar industri
const TOTP_DIGITS = 6;

/* =====================================================
 * BASE32 (dibutuhkan RFC 6238 / kompatibilitas app authenticator)
 * ===================================================== */
function base32_encode(string $data): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split($data) as $char) {
        $bits .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
    }
    $output = '';
    foreach (str_split($bits, 5) as $chunk) {
        $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
        $output .= $alphabet[bindec($chunk)];
    }
    return $output;
}

function base32_decode(string $b32): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $b32 = strtoupper(preg_replace('/[^A-Z2-7]/', '', $b32));
    $bits = '';
    foreach (str_split($b32) as $char) {
        $pos = strpos($alphabet, $char);
        if ($pos === false) {
            continue;
        }
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $output = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) {
            $output .= chr(bindec($byte));
        }
    }
    return $output;
}

/* =====================================================
 * GENERATE & VERIFIKASI KODE TOTP
 * ===================================================== */
function generate_totp_secret(): string
{
    return base32_encode(random_bytes(20)); // 160-bit, standar RFC
}

function get_totp_code(string $secretBase32, ?int $timeSlice = null): string
{
    $timeSlice ??= (int) floor(time() / TOTP_STEP);
    $secretKey = base32_decode($secretBase32);
    $time = pack('N*', 0, $timeSlice); // counter 64-bit big-endian (32-bit atas selalu 0)
    $hash = hash_hmac('sha1', $time, $secretKey, true);
    $offset = ord($hash[19]) & 0x0f;
    $truncated =
        ((ord($hash[$offset]) & 0x7f) << 24) |
        ((ord($hash[$offset + 1]) & 0xff) << 16) |
        ((ord($hash[$offset + 2]) & 0xff) << 8) |
        (ord($hash[$offset + 3]) & 0xff);
    $code = $truncated % (10 ** TOTP_DIGITS);
    return str_pad((string) $code, TOTP_DIGITS, '0', STR_PAD_LEFT);
}

/**
 * Verifikasi dengan toleransi ±1 time-step (mengakomodasi jam HP/server
 * yang sedikit tidak sinkron) tanpa membuka jendela brute force terlalu lebar.
 */
function verify_totp(string $secretBase32, string $code, int $window = 1): bool
{
    $code = preg_replace('/\D/', '', $code); // hanya digit
    if (strlen($code) !== TOTP_DIGITS) {
        return false;
    }
    $currentSlice = (int) floor(time() / TOTP_STEP);
    for ($i = -$window; $i <= $window; $i++) {
        if (hash_equals(get_totp_code($secretBase32, $currentSlice + $i), $code)) {
            return true;
        }
    }
    return false;
}

function get_totp_uri(string $secretBase32, string $username, string $issuer = 'SecureLoginApp'): string
{
    return 'otpauth://totp/' . rawurlencode($issuer) . ':' . rawurlencode($username)
        . '?secret=' . $secretBase32
        . '&issuer=' . rawurlencode($issuer)
        . '&algorithm=SHA1&digits=' . TOTP_DIGITS . '&period=' . TOTP_STEP;
}

/* =====================================================
 * ENKRIPSI SECRET 2FA SEBELUM DISIMPAN DI DATABASE
 * ===================================================== */
function encrypt_totp_secret(string $plainSecret): string
{
    $enc = aes_encrypt($plainSecret, TOTP_MASTER_KEY);
    return base64_encode($enc['iv']) . '.' . base64_encode($enc['tag']) . '.' . base64_encode($enc['ciphertext']);
}

function decrypt_totp_secret(string $packed): ?string
{
    $parts = explode('.', $packed);
    if (count($parts) !== 3) {
        return null;
    }
    [$ivB64, $tagB64, $ctB64] = $parts;
    $plain = aes_decrypt(base64_decode($ctB64), TOTP_MASTER_KEY, base64_decode($ivB64), base64_decode($tagB64));
    return $plain === false ? null : $plain;
}

/* =====================================================
 * RATE LIMITING KHUSUS VERIFIKASI KODE 2FA (anti brute force 6-digit)
 * ===================================================== */
function is_2fa_rate_limited(PDO $pdo, int $userId): bool
{
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) AS total FROM login_attempts
         WHERE identifier = :id AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)"
    );
    $stmt->execute([':id' => '2fa_user_' . $userId]);
    return ((int) $stmt->fetch()['total']) >= 8;
}

<?php

// ---- Jangan tampilkan error detail di production ----
error_reporting(E_ALL);
ini_set('display_errors', '0');   // matikan tampilan error ke user
ini_set('log_errors', '1');
ini_set('error_log', __DIR__ . '/logs/error.log');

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

ini_set('session.use_strict_mode', '1');       
ini_set('session.use_only_cookies', '1');      
ini_set('session.cookie_httponly', '1');       
ini_set('session.cookie_samesite', 'Strict');  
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

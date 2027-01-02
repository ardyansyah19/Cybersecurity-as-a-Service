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

require_once __DIR__ . '/config.php';

function aes_encrypt(string $plaintext, string $key): array
{
    $iv  = random_bytes(12); // 96-bit IV standar untuk GCM
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false) {
        throw new RuntimeException('Enkripsi gagal.');
    }
    return ['ciphertext' => $ciphertext, 'iv' => $iv, 'tag' => $tag];
}

function aes_decrypt(string $ciphertext, string $key, string $iv, string $tag)
{
    return openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function derive_key_from_password(string $password, string $salt): string
{
    return hash_pbkdf2('sha256', $password, $salt, 100000, 32, true);
}

function secure_delete_file(string $path): void
{
    if (!is_file($path)) {
        return;
    }
    $size = filesize($path);
    if ($size > 0 && $fp = fopen($path, 'r+b')) {
        fwrite($fp, random_bytes($size));
        fflush($fp);
        fclose($fp);
    }
    unlink($path);
}

/* =====================================================
 * RATE LIMITING REGISTRASI (anti spam akun)
 * ===================================================== */
function is_registration_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM registration_attempts
         WHERE ip_address = :ip AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 5;
}

function record_registration_attempt(PDO $pdo): void
{
    $stmt = $pdo->prepare('INSERT INTO registration_attempts (ip_address) VALUES (:ip)');
    $stmt->execute([':ip' => get_client_ip()]);
}

/* =====================================================
 * CSRF PROTECTION
 * ===================================================== */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_verify(?string $token): bool
{
    if (empty($_SESSION['csrf_token']) || empty($token)) {
        return false;
    }
    // hash_equals mencegah timing attack
    return hash_equals($_SESSION['csrf_token'], $token);
}

/* =====================================================
 * INPUT SANITIZATION / VALIDATION
 * ===================================================== */
function clean_input(string $value): string
{
    return trim(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'));
}

function is_valid_username(string $username): bool
{
    return (bool) preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username);
}

function is_strong_password(string $password): bool
{
    // Minimal 10 karakter, ada huruf besar, kecil, angka, dan simbol
    return strlen($password) >= 10
        && preg_match('/[A-Z]/', $password)
        && preg_match('/[a-z]/', $password)
        && preg_match('/[0-9]/', $password)
        && preg_match('/[\W_]/', $password);
}

/* =====================================================
 * PASSWORD HASHING (dengan "pepper" tambahan di luar DB)
 * ===================================================== */
function hash_password(string $plainPassword): string
{
    // Pepper: rahasia yang disimpan di kode/ENV, bukan di database.
    // Jika database bocor, hash saja tidak cukup untuk brute force tanpa pepper.
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash($peppered, $algo, ['cost' => 12]);
}

function verify_password(string $plainPassword, string $hash): bool
{
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    return password_verify($peppered, $hash);
}

/**
 * Cek apakah hash lama perlu di-upgrade (misal cost factor dinaikkan,
 * atau server baru mendukung Argon2id padahal hash lama masih bcrypt).
 * Panggil setelah verify_password() berhasil, lalu update DB.
 */
function password_needs_upgrade(string $hash): bool
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_needs_rehash($hash, $algo, ['cost' => 12]);
}

/**
 * Honeypot sederhana: field tersembunyi yang hanya akan diisi oleh bot.
 * Jika terisi, anggap submission sebagai bot dan tolak diam-diam.
 */
function is_honeypot_triggered(): bool
{
    return !empty($_POST['website_url'] ?? '');
}

/* =====================================================
 * RATE LIMITING & ANTI BRUTE-FORCE
 * ===================================================== */
function get_client_ip(): string
{
    // X-Forwarded-For bisa dipalsukan, gunakan hanya jika di belakang proxy tepercaya.
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

function record_login_attempt(PDO $pdo, string $identifier, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO login_attempts (identifier, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([
        ':id' => $identifier,
        ':ip' => get_client_ip(),
        ':ok' => $success ? 1 : 0,
    ]);
}

function is_ip_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM login_attempts
         WHERE ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip(), ':minutes' => RATE_LIMIT_WINDOW_MIN]);
    $row = $stmt->fetch();
    return ((int) $row['total']) >= RATE_LIMIT_MAX_PER_IP;
}

/**
 * Rate limit generik untuk aksi sensitif lain (mis. permintaan reset password)
 * yang tidak cocok dimasukkan ke penghitungan gagal-login biasa.
 * Menghitung SEMUA baris (sukses maupun gagal) dalam window waktu, per IP.
 */
function is_action_rate_limited(PDO $pdo, string $identifierPrefix, int $maxAttempts = 5, int $windowMinutes = 15): bool
{
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) AS total FROM login_attempts
         WHERE identifier LIKE :prefix AND ip_address = :ip
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)"
    );
    $stmt->execute([':prefix' => $identifierPrefix . '%', ':ip' => get_client_ip(), ':minutes' => $windowMinutes]);
    return ((int) $stmt->fetch()['total']) >= $maxAttempts;
}

function is_account_locked(array $user): bool
{
    return !empty($user['locked_until']) && strtotime($user['locked_until']) > time();
}

function register_failed_attempt(PDO $pdo, array $user): void
{
    $attempts = (int) $user['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= MAX_LOGIN_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . LOCKOUT_DURATION_MIN . ' minutes'));
        $attempts = 0; // reset counter setelah dikunci
    }

    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = :attempts, locked_until = :locked WHERE id = :id'
    );
    $stmt->execute([':attempts' => $attempts, ':locked' => $lockUntil, ':id' => $user['id']]);
}

function reset_failed_attempts(PDO $pdo, int $userId): void
{
    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = :id'
    );
    $stmt->execute([':id' => $userId]);
}

/* =====================================================
 * AUDIT LOG
 * ===================================================== */
function log_activity(PDO $pdo, ?int $userId, string $action): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO activity_log (user_id, action, ip_address, user_agent)
         VALUES (:uid, :action, :ip, :ua)'
    );
    $stmt->execute([
        ':uid'    => $userId,
        ':action' => $action,
        ':ip'     => get_client_ip(),
        ':ua'     => substr($_SERVER['HTTP_USER_AGENT'] ?? 'unknown', 0, 255),
    ]);
}

/* =====================================================
 * AUTH GUARD — panggil di halaman yang perlu login
 * ===================================================== */
function require_login(): void
{
    if (empty($_SESSION['user_id'])) {
        header('Location: login.php');
        exit;
    }
}

<?php

require_once __DIR__ . '/config.php';

function aes_encrypt(string $plaintext, string $key): array
{
    $iv  = random_bytes(12); // 96-bit IV standar untuk GCM
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false) {
        throw new RuntimeException('Enkripsi gagal.');
    }
    return ['ciphertext' => $ciphertext, 'iv' => $iv, 'tag' => $tag];
}

function aes_decrypt(string $ciphertext, string $key, string $iv, string $tag)
{
    return openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function derive_key_from_password(string $password, string $salt): string
{
    return hash_pbkdf2('sha256', $password, $salt, 100000, 32, true);
}

function secure_delete_file(string $path): void
{
    if (!is_file($path)) {
        return;
    }
    $size = filesize($path);
    if ($size > 0 && $fp = fopen($path, 'r+b')) {
        fwrite($fp, random_bytes($size));
        fflush($fp);
        fclose($fp);
    }
    unlink($path);
}

/* =====================================================
 * RATE LIMITING REGISTRASI (anti spam akun)
 * ===================================================== */
function is_registration_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM registration_attempts
         WHERE ip_address = :ip AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 5;
}

function record_registration_attempt(PDO $pdo): void
{
    $stmt = $pdo->prepare('INSERT INTO registration_attempts (ip_address) VALUES (:ip)');
    $stmt->execute([':ip' => get_client_ip()]);
}

/* =====================================================
 * CSRF PROTECTION
 * ===================================================== */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_verify(?string $token): bool
{
    if (empty($_SESSION['csrf_token']) || empty($token)) {
        return false;
    }
    // hash_equals mencegah timing attack
    return hash_equals($_SESSION['csrf_token'], $token);
}

/* =====================================================
 * INPUT SANITIZATION / VALIDATION
 * ===================================================== */
function clean_input(string $value): string
{
    return trim(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'));
}

function is_valid_username(string $username): bool
{
    return (bool) preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username);
}

function is_strong_password(string $password): bool
{
    // Minimal 10 karakter, ada huruf besar, kecil, angka, dan simbol
    return strlen($password) >= 10
        && preg_match('/[A-Z]/', $password)
        && preg_match('/[a-z]/', $password)
        && preg_match('/[0-9]/', $password)
        && preg_match('/[\W_]/', $password);
}

/* =====================================================
 * PASSWORD HASHING (dengan "pepper" tambahan di luar DB)
 * ===================================================== */
function hash_password(string $plainPassword): string
{
    // Pepper: rahasia yang disimpan di kode/ENV, bukan di database.
    // Jika database bocor, hash saja tidak cukup untuk brute force tanpa pepper.
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash($peppered, $algo, ['cost' => 12]);
}

function verify_password(string $plainPassword, string $hash): bool
{
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    return password_verify($peppered, $hash);
}

/**
 * Cek apakah hash lama perlu di-upgrade (misal cost factor dinaikkan,
 * atau server baru mendukung Argon2id padahal hash lama masih bcrypt).
 * Panggil setelah verify_password() berhasil, lalu update DB.
 */
function password_needs_upgrade(string $hash): bool
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_needs_rehash($hash, $algo, ['cost' => 12]);
}

/**
 * Honeypot sederhana: field tersembunyi yang hanya akan diisi oleh bot.
 * Jika terisi, anggap submission sebagai bot dan tolak diam-diam.
 */
function is_honeypot_triggered(): bool
{
    return !empty($_POST['website_url'] ?? '');
}

/* =====================================================
 * RATE LIMITING & ANTI BRUTE-FORCE
 * ===================================================== */
function get_client_ip(): string
{
    // X-Forwarded-For bisa dipalsukan, gunakan hanya jika di belakang proxy tepercaya.
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

function record_login_attempt(PDO $pdo, string $identifier, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO login_attempts (identifier, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([
        ':id' => $identifier,
        ':ip' => get_client_ip(),
        ':ok' => $success ? 1 : 0,
    ]);
}

function is_ip_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM login_attempts
         WHERE ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip(), ':minutes' => RATE_LIMIT_WINDOW_MIN]);
    $row = $stmt->fetch();
    return ((int) $row['total']) >= RATE_LIMIT_MAX_PER_IP;
}

/**
 * Rate limit generik untuk aksi sensitif lain (mis. permintaan reset password)
 * yang tidak cocok dimasukkan ke penghitungan gagal-login biasa.
 * Menghitung SEMUA baris (sukses maupun gagal) dalam window waktu, per IP.
 */
function is_action_rate_limited(PDO $pdo, string $identifierPrefix, int $maxAttempts = 5, int $windowMinutes = 15): bool
{
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) AS total FROM login_attempts
         WHERE identifier LIKE :prefix AND ip_address = :ip
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)"
    );
    $stmt->execute([':prefix' => $identifierPrefix . '%', ':ip' => get_client_ip(), ':minutes' => $windowMinutes]);
    return ((int) $stmt->fetch()['total']) >= $maxAttempts;
}

function is_account_locked(array $user): bool
{
    return !empty($user['locked_until']) && strtotime($user['locked_until']) > time();
}

function register_failed_attempt(PDO $pdo, array $user): void
{
    $attempts = (int) $user['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= MAX_LOGIN_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . LOCKOUT_DURATION_MIN . ' minutes'));
        $attempts = 0; // reset counter setelah dikunci
    }

    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = :attempts, locked_until = :locked WHERE id = :id'
    );
    $stmt->execute([':attempts' => $attempts, ':locked' => $lockUntil, ':id' => $user['id']]);
}

function reset_failed_attempts(PDO $pdo, int $userId): void
{
    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = :id'
    );
    $stmt->execute([':id' => $userId]);
}

/* =====================================================
 * AUDIT LOG
 * ===================================================== */
function log_activity(PDO $pdo, ?int $userId, string $action): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO activity_log (user_id, action, ip_address, user_agent)
         VALUES (:uid, :action, :ip, :ua)'
    );
    $stmt->execute([
        ':uid'    => $userId,
        ':action' => $action,
        ':ip'     => get_client_ip(),
        ':ua'     => substr($_SERVER['HTTP_USER_AGENT'] ?? 'unknown', 0, 255),
    ]);
}

/* =====================================================
 * AUTH GUARD — panggil di halaman yang perlu login
 * ===================================================== */
function require_login(): void
{
    if (empty($_SESSION['user_id'])) {
        header('Location: login.php');
        exit;
    }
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

require_once __DIR__ . '/config.php';

function aes_encrypt(string $plaintext, string $key): array
{
    $iv  = random_bytes(12); // 96-bit IV standar untuk GCM
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false) {
        throw new RuntimeException('Enkripsi gagal.');
    }
    return ['ciphertext' => $ciphertext, 'iv' => $iv, 'tag' => $tag];
}

function aes_decrypt(string $ciphertext, string $key, string $iv, string $tag)
{
    return openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function derive_key_from_password(string $password, string $salt): string
{
    return hash_pbkdf2('sha256', $password, $salt, 100000, 32, true);
}

function secure_delete_file(string $path): void
{
    if (!is_file($path)) {
        return;
    }
    $size = filesize($path);
    if ($size > 0 && $fp = fopen($path, 'r+b')) {
        fwrite($fp, random_bytes($size));
        fflush($fp);
        fclose($fp);
    }
    unlink($path);
}

/* =====================================================
 * RATE LIMITING REGISTRASI (anti spam akun)
 * ===================================================== */
function is_registration_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM registration_attempts
         WHERE ip_address = :ip AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 5;
}

function record_registration_attempt(PDO $pdo): void
{
    $stmt = $pdo->prepare('INSERT INTO registration_attempts (ip_address) VALUES (:ip)');
    $stmt->execute([':ip' => get_client_ip()]);
}

/* =====================================================
 * CSRF PROTECTION
 * ===================================================== */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_verify(?string $token): bool
{
    if (empty($_SESSION['csrf_token']) || empty($token)) {
        return false;
    }
    // hash_equals mencegah timing attack
    return hash_equals($_SESSION['csrf_token'], $token);
}

/* =====================================================
 * INPUT SANITIZATION / VALIDATION
 * ===================================================== */
function clean_input(string $value): string
{
    return trim(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'));
}

function is_valid_username(string $username): bool
{
    return (bool) preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username);
}

function is_strong_password(string $password): bool
{
    // Minimal 10 karakter, ada huruf besar, kecil, angka, dan simbol
    return strlen($password) >= 10
        && preg_match('/[A-Z]/', $password)
        && preg_match('/[a-z]/', $password)
        && preg_match('/[0-9]/', $password)
        && preg_match('/[\W_]/', $password);
}

/* =====================================================
 * PASSWORD HASHING (dengan "pepper" tambahan di luar DB)
 * ===================================================== */
function hash_password(string $plainPassword): string
{
    // Pepper: rahasia yang disimpan di kode/ENV, bukan di database.
    // Jika database bocor, hash saja tidak cukup untuk brute force tanpa pepper.
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash($peppered, $algo, ['cost' => 12]);
}

function verify_password(string $plainPassword, string $hash): bool
{
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    return password_verify($peppered, $hash);
}

/**
 * Cek apakah hash lama perlu di-upgrade (misal cost factor dinaikkan,
 * atau server baru mendukung Argon2id padahal hash lama masih bcrypt).
 * Panggil setelah verify_password() berhasil, lalu update DB.
 */
function password_needs_upgrade(string $hash): bool
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_needs_rehash($hash, $algo, ['cost' => 12]);
}

/**
 * Honeypot sederhana: field tersembunyi yang hanya akan diisi oleh bot.
 * Jika terisi, anggap submission sebagai bot dan tolak diam-diam.
 */
function is_honeypot_triggered(): bool
{
    return !empty($_POST['website_url'] ?? '');
}

/* =====================================================
 * RATE LIMITING & ANTI BRUTE-FORCE
 * ===================================================== */
function get_client_ip(): string
{
    // X-Forwarded-For bisa dipalsukan, gunakan hanya jika di belakang proxy tepercaya.
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

function record_login_attempt(PDO $pdo, string $identifier, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO login_attempts (identifier, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([
        ':id' => $identifier,
        ':ip' => get_client_ip(),
        ':ok' => $success ? 1 : 0,
    ]);
}

function is_ip_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM login_attempts
         WHERE ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip(), ':minutes' => RATE_LIMIT_WINDOW_MIN]);
    $row = $stmt->fetch();
    return ((int) $row['total']) >= RATE_LIMIT_MAX_PER_IP;
}

/**
 * Rate limit generik untuk aksi sensitif lain (mis. permintaan reset password)
 * yang tidak cocok dimasukkan ke penghitungan gagal-login biasa.
 * Menghitung SEMUA baris (sukses maupun gagal) dalam window waktu, per IP.
 */
function is_action_rate_limited(PDO $pdo, string $identifierPrefix, int $maxAttempts = 5, int $windowMinutes = 15): bool
{
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) AS total FROM login_attempts
         WHERE identifier LIKE :prefix AND ip_address = :ip
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)"
    );
    $stmt->execute([':prefix' => $identifierPrefix . '%', ':ip' => get_client_ip(), ':minutes' => $windowMinutes]);
    return ((int) $stmt->fetch()['total']) >= $maxAttempts;
}

function is_account_locked(array $user): bool
{
    return !empty($user['locked_until']) && strtotime($user['locked_until']) > time();
}

function register_failed_attempt(PDO $pdo, array $user): void
{
    $attempts = (int) $user['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= MAX_LOGIN_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . LOCKOUT_DURATION_MIN . ' minutes'));
        $attempts = 0; // reset counter setelah dikunci
    }

    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = :attempts, locked_until = :locked WHERE id = :id'
    );
    $stmt->execute([':attempts' => $attempts, ':locked' => $lockUntil, ':id' => $user['id']]);
}

function reset_failed_attempts(PDO $pdo, int $userId): void
{
    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = :id'
    );
    $stmt->execute([':id' => $userId]);
}

/* =====================================================
 * AUDIT LOG
 * ===================================================== */
function log_activity(PDO $pdo, ?int $userId, string $action): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO activity_log (user_id, action, ip_address, user_agent)
         VALUES (:uid, :action, :ip, :ua)'
    );
    $stmt->execute([
        ':uid'    => $userId,
        ':action' => $action,
        ':ip'     => get_client_ip(),
        ':ua'     => substr($_SERVER['HTTP_USER_AGENT'] ?? 'unknown', 0, 255),
    ]);
}

/* =====================================================
 * AUTH GUARD — panggil di halaman yang perlu login
 * ===================================================== */
function require_login(): void
{
    if (empty($_SESSION['user_id'])) {
        header('Location: login.php');
        exit;
    }
}

<?php

require_once __DIR__ . '/config.php';

function aes_encrypt(string $plaintext, string $key): array
{
    $iv  = random_bytes(12); // 96-bit IV standar untuk GCM
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    if ($ciphertext === false) {
        throw new RuntimeException('Enkripsi gagal.');
    }
    return ['ciphertext' => $ciphertext, 'iv' => $iv, 'tag' => $tag];
}

function aes_decrypt(string $ciphertext, string $key, string $iv, string $tag)
{
    return openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
}

function derive_key_from_password(string $password, string $salt): string
{
    return hash_pbkdf2('sha256', $password, $salt, 100000, 32, true);
}

function secure_delete_file(string $path): void
{
    if (!is_file($path)) {
        return;
    }
    $size = filesize($path);
    if ($size > 0 && $fp = fopen($path, 'r+b')) {
        fwrite($fp, random_bytes($size));
        fflush($fp);
        fclose($fp);
    }
    unlink($path);
}

/* =====================================================
 * RATE LIMITING REGISTRASI (anti spam akun)
 * ===================================================== */
function is_registration_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM registration_attempts
         WHERE ip_address = :ip AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 5;
}

function record_registration_attempt(PDO $pdo): void
{
    $stmt = $pdo->prepare('INSERT INTO registration_attempts (ip_address) VALUES (:ip)');
    $stmt->execute([':ip' => get_client_ip()]);
}

/* =====================================================
 * CSRF PROTECTION
 * ===================================================== */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_verify(?string $token): bool
{
    if (empty($_SESSION['csrf_token']) || empty($token)) {
        return false;
    }
    // hash_equals mencegah timing attack
    return hash_equals($_SESSION['csrf_token'], $token);
}

/* =====================================================
 * INPUT SANITIZATION / VALIDATION
 * ===================================================== */
function clean_input(string $value): string
{
    return trim(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'));
}

function is_valid_username(string $username): bool
{
    return (bool) preg_match('/^[a-zA-Z0-9_]{3,30}$/', $username);
}

function is_strong_password(string $password): bool
{
    // Minimal 10 karakter, ada huruf besar, kecil, angka, dan simbol
    return strlen($password) >= 10
        && preg_match('/[A-Z]/', $password)
        && preg_match('/[a-z]/', $password)
        && preg_match('/[0-9]/', $password)
        && preg_match('/[\W_]/', $password);
}

/* =====================================================
 * PASSWORD HASHING (dengan "pepper" tambahan di luar DB)
 * ===================================================== */
function hash_password(string $plainPassword): string
{
    // Pepper: rahasia yang disimpan di kode/ENV, bukan di database.
    // Jika database bocor, hash saja tidak cukup untuk brute force tanpa pepper.
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash($peppered, $algo, ['cost' => 12]);
}

function verify_password(string $plainPassword, string $hash): bool
{
    $peppered = hash_hmac('sha256', $plainPassword, PEPPER);
    return password_verify($peppered, $hash);
}

/**
 * Cek apakah hash lama perlu di-upgrade (misal cost factor dinaikkan,
 * atau server baru mendukung Argon2id padahal hash lama masih bcrypt).
 * Panggil setelah verify_password() berhasil, lalu update DB.
 */
function password_needs_upgrade(string $hash): bool
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_needs_rehash($hash, $algo, ['cost' => 12]);
}

/**
 * Honeypot sederhana: field tersembunyi yang hanya akan diisi oleh bot.
 * Jika terisi, anggap submission sebagai bot dan tolak diam-diam.
 */
function is_honeypot_triggered(): bool
{
    return !empty($_POST['website_url'] ?? '');
}

/* =====================================================
 * RATE LIMITING & ANTI BRUTE-FORCE
 * ===================================================== */
function get_client_ip(): string
{
    // X-Forwarded-For bisa dipalsukan, gunakan hanya jika di belakang proxy tepercaya.
    return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
}

function record_login_attempt(PDO $pdo, string $identifier, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO login_attempts (identifier, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([
        ':id' => $identifier,
        ':ip' => get_client_ip(),
        ':ok' => $success ? 1 : 0,
    ]);
}

function is_ip_rate_limited(PDO $pdo): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM login_attempts
         WHERE ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)'
    );
    $stmt->execute([':ip' => get_client_ip(), ':minutes' => RATE_LIMIT_WINDOW_MIN]);
    $row = $stmt->fetch();
    return ((int) $row['total']) >= RATE_LIMIT_MAX_PER_IP;
}

/**
 * Rate limit generik untuk aksi sensitif lain (mis. permintaan reset password)
 * yang tidak cocok dimasukkan ke penghitungan gagal-login biasa.
 * Menghitung SEMUA baris (sukses maupun gagal) dalam window waktu, per IP.
 */
function is_action_rate_limited(PDO $pdo, string $identifierPrefix, int $maxAttempts = 5, int $windowMinutes = 15): bool
{
    $stmt = $pdo->prepare(
        "SELECT COUNT(*) AS total FROM login_attempts
         WHERE identifier LIKE :prefix AND ip_address = :ip
           AND attempted_at > (NOW() - INTERVAL :minutes MINUTE)"
    );
    $stmt->execute([':prefix' => $identifierPrefix . '%', ':ip' => get_client_ip(), ':minutes' => $windowMinutes]);
    return ((int) $stmt->fetch()['total']) >= $maxAttempts;
}

function is_account_locked(array $user): bool
{
    return !empty($user['locked_until']) && strtotime($user['locked_until']) > time();
}

function register_failed_attempt(PDO $pdo, array $user): void
{
    $attempts = (int) $user['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= MAX_LOGIN_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . LOCKOUT_DURATION_MIN . ' minutes'));
        $attempts = 0; // reset counter setelah dikunci
    }

    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = :attempts, locked_until = :locked WHERE id = :id'
    );
    $stmt->execute([':attempts' => $attempts, ':locked' => $lockUntil, ':id' => $user['id']]);
}

function reset_failed_attempts(PDO $pdo, int $userId): void
{
    $stmt = $pdo->prepare(
        'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = :id'
    );
    $stmt->execute([':id' => $userId]);
}

/* =====================================================
 * AUDIT LOG
 * ===================================================== */
function log_activity(PDO $pdo, ?int $userId, string $action): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO activity_log (user_id, action, ip_address, user_agent)
         VALUES (:uid, :action, :ip, :ua)'
    );
    $stmt->execute([
        ':uid'    => $userId,
        ':action' => $action,
        ':ip'     => get_client_ip(),
        ':ua'     => substr($_SERVER['HTTP_USER_AGENT'] ?? 'unknown', 0, 255),
    ]);
}

/* =====================================================
 * AUTH GUARD — panggil di halaman yang perlu login
 * ===================================================== */
function require_login(): void
{
    if (empty($_SESSION['user_id'])) {
        header('Location: login.php');
        exit;
    }
}

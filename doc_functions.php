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

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
}
<?php

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
}

<?php

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
}
<?php

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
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

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
}
<?php

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
}

<?php

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
}
<?php

require_once __DIR__ . '/functions.php';

function validate_uploaded_file(array $file): array
{
    $errors = [];

    if (!isset($file['error']) || $file['error'] !== UPLOAD_ERR_OK) {
        $errors[] = 'Upload gagal (kode error: ' . ($file['error'] ?? 'unknown') . ').';
        return $errors;
    }

    if ($file['size'] > MAX_UPLOAD_SIZE) {
        $errors[] = 'Ukuran file melebihi batas ' . (MAX_UPLOAD_SIZE / 1024 / 1024) . ' MB.';
    }

    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    if (!array_key_exists($ext, ALLOWED_DOC_TYPES)) {
        $errors[] = 'Ekstensi file tidak diizinkan. Hanya PDF, DOC, DOCX.';
        return $errors;
    }

    // Jangan percaya Content-Type dari browser — cek magic bytes asli via fileinfo
    $finfo = finfo_open(FILEINFO_MIME_TYPE);
    $realMime = finfo_file($finfo, $file['tmp_name']);
    finfo_close($finfo);

    // Beberapa .docx terdeteksi sebagai application/zip oleh finfo (karena docx = zip container)
    $validMimes = [ALLOWED_DOC_TYPES[$ext]];
    if ($ext === 'docx') {
        $validMimes[] = 'application/zip';
    }

    if (!in_array($realMime, $validMimes, true)) {
        $errors[] = 'Isi file tidak cocok dengan ekstensinya (terdeteksi: ' . htmlspecialchars($realMime) . '). Upload ditolak demi keamanan.';
    }

    return $errors;
}

/* =====================================================
 * UPLOAD + ENKRIPSI DOKUMEN BARU
 * ===================================================== */
function store_encrypted_document(PDO $pdo, int $ownerId, array $file, string $docPassword, ?string $expiresAt = null): string
{
    $plaintext = file_get_contents($file['tmp_name']);
    if ($plaintext === false) {
        throw new RuntimeException('Gagal membaca file yang diupload.');
    }

    $ext  = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
    $mime = ALLOWED_DOC_TYPES[$ext];

    // 1) Enkripsi isi file dengan DEK acak
    $dek = random_bytes(32);
    $fileEnc = aes_encrypt($plaintext, $dek);

    // 1b) Enkripsi NAMA FILE juga dengan DEK yang sama (IV berbeda tiap enkripsi)
    //     -> nama file tidak bocor di database sebelum password diverifikasi.
    $nameEnc = aes_encrypt($file['name'], $dek);

    // 2) Bungkus DEK dengan kunci turunan PASSWORD dokumen
    $salt = random_bytes(16);
    $pwKey = derive_key_from_password($docPassword, $salt);
    $pwWrap = aes_encrypt($dek, $pwKey);

    // 3) Bungkus DEK dengan MASTER KEY server (untuk akses owner tanpa password)
    $ownerWrap = aes_encrypt($dek, DOC_MASTER_KEY);

    // 4) Simpan ciphertext file ke disk dengan nama acak (bukan nama asli)
    if (!is_dir(STORAGE_DIR)) {
        mkdir(STORAGE_DIR, 0700, true);
    }
    $storedFilename = bin2hex(random_bytes(24)) . '.enc';
    file_put_contents(STORAGE_DIR . '/' . $storedFilename, $fileEnc['ciphertext']);
    chmod(STORAGE_DIR . '/' . $storedFilename, 0600);

    // 5) Hapus segera semua salinan plaintext & DEK dari memori (sedapat mungkin)
    sodium_memzero($plaintext);
    sodium_memzero($dek);
    sodium_memzero($pwKey);

    // 6) Simpan metadata ke database (TIDAK ADA plaintext/DEK di sini)
    $shareToken = bin2hex(random_bytes(32)); // token 256-bit, anti-tebak

    $stmt = $pdo->prepare(
        'INSERT INTO documents (
            share_token, owner_id, encrypted_filename, filename_iv, filename_tag,
            stored_filename, mime_type, file_size,
            file_iv, file_tag,
            password_salt, pw_wrap_iv, pw_wrap_tag, pw_wrapped_dek,
            owner_wrap_iv, owner_wrap_tag, owner_wrapped_dek,
            expires_at
        ) VALUES (
            :token, :owner, :encname, :nameiv, :nametag,
            :stored, :mime, :size,
            :fiv, :ftag,
            :salt, :pwiv, :pwtag, :pwdek,
            :oiv, :otag, :odek,
            :expires
        )'
    );
    $stmt->execute([
        ':token'   => $shareToken,
        ':owner'   => $ownerId,
        ':encname' => base64_encode($nameEnc['ciphertext']),
        ':nameiv'  => base64_encode($nameEnc['iv']),
        ':nametag' => base64_encode($nameEnc['tag']),
        ':stored'  => $storedFilename,
        ':mime'    => $mime,
        ':size'    => $file['size'],
        ':fiv'     => base64_encode($fileEnc['iv']),
        ':ftag'    => base64_encode($fileEnc['tag']),
        ':salt'    => base64_encode($salt),
        ':pwiv'    => base64_encode($pwWrap['iv']),
        ':pwtag'   => base64_encode($pwWrap['tag']),
        ':pwdek'   => base64_encode($pwWrap['ciphertext']),
        ':oiv'     => base64_encode($ownerWrap['iv']),
        ':otag'    => base64_encode($ownerWrap['tag']),
        ':odek'    => base64_encode($ownerWrap['ciphertext']),
        ':expires' => $expiresAt,
    ]);

    log_activity($pdo, $ownerId, 'DOCUMENT_UPLOAD');

    return $shareToken;
}

/* =====================================================
 * RATE LIMITING KHUSUS DOKUMEN (per dokumen + per IP)
 * ===================================================== */
function is_document_locked(array $doc): bool
{
    return !empty($doc['locked_until']) && strtotime($doc['locked_until']) > time();
}

function record_document_attempt(PDO $pdo, int $documentId, bool $success): void
{
    $stmt = $pdo->prepare(
        'INSERT INTO document_access_log (document_id, ip_address, success) VALUES (:id, :ip, :ok)'
    );
    $stmt->execute([':id' => $documentId, ':ip' => get_client_ip(), ':ok' => $success ? 1 : 0]);
}

function register_document_failed_attempt(PDO $pdo, array $doc): void
{
    $attempts = (int) $doc['failed_attempts'] + 1;
    $lockUntil = null;

    if ($attempts >= DOC_MAX_ATTEMPTS) {
        $lockUntil = date('Y-m-d H:i:s', strtotime('+' . DOC_LOCKOUT_MIN . ' minutes'));
        $attempts = 0;
    }

    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = :a, locked_until = :l WHERE id = :id');
    $stmt->execute([':a' => $attempts, ':l' => $lockUntil, ':id' => $doc['id']]);
}

function reset_document_failed_attempts(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET failed_attempts = 0, locked_until = NULL WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

function is_document_ip_rate_limited(PDO $pdo, int $documentId): bool
{
    $stmt = $pdo->prepare(
        'SELECT COUNT(*) AS total FROM document_access_log
         WHERE document_id = :doc AND ip_address = :ip AND success = 0
           AND attempted_at > (NOW() - INTERVAL 10 MINUTE)'
    );
    $stmt->execute([':doc' => $documentId, ':ip' => get_client_ip()]);
    return ((int) $stmt->fetch()['total']) >= 20;
}

/* =====================================================
 * BUKA DOKUMEN VIA PASSWORD (untuk penerima/publik)
 * Mengembalikan ['content' => ..., 'filename' => ...], atau null jika password salah.
 * ===================================================== */
function open_document_with_password(array $doc, string $password): ?array
{
    $salt  = base64_decode($doc['password_salt']);
    $pwKey = derive_key_from_password($password, $salt);

    $dek = aes_decrypt(
        base64_decode($doc['pw_wrapped_dek']),
        $pwKey,
        base64_decode($doc['pw_wrap_iv']),
        base64_decode($doc['pw_wrap_tag'])
    );

    if ($dek === false) {
        return null; // password salah -> auth tag GCM tidak cocok
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/* =====================================================
 * BUKA DOKUMEN SEBAGAI OWNER (tanpa password, via master key)
 * ===================================================== */
function open_document_as_owner(array $doc): ?array
{
    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );

    if ($dek === false) {
        return null;
    }

    $result = decrypt_document_payload($doc, $dek);
    sodium_memzero($dek);

    return $result;
}

/**
 * Helper bersama: dekripsi isi file + nama file asli memakai DEK yang sudah dibuka.
 * Mendukung dokumen lama (pra-migrasi v2) yang masih pakai kolom original_filename plaintext.
 */
function decrypt_document_payload(array $doc, string $dek): ?array
{
    $ciphertext = file_get_contents(STORAGE_DIR . '/' . $doc['stored_filename']);
    $plaintext = aes_decrypt(
        $ciphertext,
        $dek,
        base64_decode($doc['file_iv']),
        base64_decode($doc['file_tag'])
    );

    if ($plaintext === false) {
        return null;
    }

    // Dokumen baru (v2): nama file terenkripsi. Dokumen lama: masih plaintext di kolom original_filename.
    if (!empty($doc['encrypted_filename'])) {
        $filename = aes_decrypt(
            base64_decode($doc['encrypted_filename']),
            $dek,
            base64_decode($doc['filename_iv']),
            base64_decode($doc['filename_tag'])
        );
        if ($filename === false) {
            $filename = 'dokumen_tanpa_nama';
        }
    } else {
        $filename = $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    return ['content' => $plaintext, 'filename' => $filename];
}

function increment_download_count(PDO $pdo, int $documentId): void
{
    $stmt = $pdo->prepare('UPDATE documents SET download_count = download_count + 1 WHERE id = :id');
    $stmt->execute([':id' => $documentId]);
}

/**
 * Dekripsi HANYA nama file (tanpa buka isi dokumen) — dipakai untuk menampilkan
 * daftar "Dokumen Saya" tanpa perlu load seluruh isi file ke memori.
 */
function decrypt_document_filename_only(array $doc): string
{
    if (empty($doc['encrypted_filename'])) {
        return $doc['original_filename'] ?? 'dokumen_tanpa_nama';
    }

    $dek = aes_decrypt(
        base64_decode($doc['owner_wrapped_dek']),
        DOC_MASTER_KEY,
        base64_decode($doc['owner_wrap_iv']),
        base64_decode($doc['owner_wrap_tag'])
    );
    if ($dek === false) {
        return 'dokumen_tidak_dikenal';
    }

    $filename = aes_decrypt(
        base64_decode($doc['encrypted_filename']),
        $dek,
        base64_decode($doc['filename_iv']),
        base64_decode($doc['filename_tag'])
    );
    sodium_memzero($dek);

    return $filename === false ? 'dokumen_tidak_dikenal' : $filename;
}

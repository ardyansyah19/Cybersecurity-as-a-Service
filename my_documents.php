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
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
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
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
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
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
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
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/doc_functions.php';
// CATATAN: halaman ini SENGAJA tidak require_login() — siapa pun dengan link + password bisa akses.

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$lockMessage = null;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link tidak valid.');
}

$stmt = $pdo->prepare('SELECT * FROM documents WHERE share_token = :token AND is_active = 1 LIMIT 1');
$stmt->execute([':token' => $token]);
$doc = $stmt->fetch();

if (!$doc) {
    http_response_code(404);
    die('Dokumen tidak ditemukan atau sudah dihapus.');
}

if ($doc['expires_at'] && strtotime($doc['expires_at']) < time()) {
    http_response_code(410);
    die('Link ini sudah kedaluwarsa.');
}

if ($doc['max_downloads'] !== null && $doc['download_count'] >= $doc['max_downloads']) {
    http_response_code(410);
    die('Batas jumlah unduhan untuk dokumen ini sudah tercapai.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_document_ip_rate_limited($pdo, $doc['id'])) {
        $errors[] = 'Terlalu banyak percobaan dari alamat ini. Coba lagi nanti.';
    } elseif (is_document_locked($doc)) {
        $lockMessage = 'Dokumen dikunci sementara karena terlalu banyak percobaan password salah. Coba lagi setelah ' . DOC_LOCKOUT_MIN . ' menit.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $result = open_document_with_password($doc, $password);

        if ($result === null) {
            register_document_failed_attempt($pdo, $doc);
            record_document_attempt($pdo, $doc['id'], false);
            $errors[] = 'Password salah.';
        } else {
            reset_document_failed_attempts($pdo, $doc['id']);
            record_document_attempt($pdo, $doc['id'], true);
            increment_download_count($pdo, $doc['id']);

            header('Content-Type: ' . $doc['mime_type']);
            header('Content-Disposition: attachment; filename="' . basename($result['filename']) . '"');
            header('Content-Length: ' . strlen($result['content']));
            header('X-Content-Type-Options: nosniff');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo $result['content'];
            sodium_memzero($result['content']);
            exit;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Terlindungi</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4);text-align:center}
  h1{color:#f1f5f9;font-size:1.2rem}
  .file{color:#93c5fd;font-weight:600;margin:.5rem 0 1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;text-align:left}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .lock{background:#78350f;color:#fde68a;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔒 Dokumen Terlindungi</h1>
    <div class="file">📄 Dokumen rahasia</div>
    <p style="color:#94a3b8;font-size:.8rem;margin-top:-.5rem">Nama &amp; isi file disembunyikan sampai password benar dimasukkan. Masukkan password yang diberikan pengirim.</p>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>
    <?php if ($lockMessage): ?>
      <div class="lock"><?= htmlspecialchars($lockMessage) ?></div>
    <?php endif; ?>

    <form method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
      <label for="password">Password Dokumen</label>
      <input type="password" id="password" name="password" required autofocus>
      <button type="submit">Buka &amp; Unduh</button>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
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
require_once __DIR__ . '/functions.php';

if (!empty($_SESSION['user_id'])) {
    log_activity($pdo, $_SESSION['user_id'], 'LOGOUT');
}

// Hancurkan session secara menyeluruh
$_SESSION = [];

if (ini_get('session.use_cookies')) {
    $params = session_get_cookie_params();
    setcookie(session_name(), '', time() - 42000,
        $params['path'], $params['domain'], $params['secure'], $params['httponly']);
}

session_destroy();
header('Location: login.php');
exit;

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

// Hapus dokumen
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['delete_id'])) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT * FROM documents WHERE id = :id AND owner_id = :uid');
        $stmt->execute([':id' => (int) $_POST['delete_id'], ':uid' => $_SESSION['user_id']]);
        $doc = $stmt->fetch();

        if ($doc) {
            secure_delete_file(STORAGE_DIR . '/' . $doc['stored_filename']); // timpa lalu hapus, bukan cuma unlink
            $del = $pdo->prepare('DELETE FROM documents WHERE id = :id');
            $del->execute([':id' => $doc['id']]);
            log_activity($pdo, $_SESSION['user_id'], 'DOCUMENT_DELETE');
        }
    }
}

$stmt = $pdo->prepare(
    'SELECT id, share_token, original_filename, encrypted_filename, filename_iv, filename_tag,
            owner_wrapped_dek, owner_wrap_iv, owner_wrap_tag,
            file_size, mime_type, expires_at, download_count, created_at, is_active
     FROM documents WHERE owner_id = :uid ORDER BY created_at DESC'
);
$stmt->execute([':uid' => $_SESSION['user_id']]);
$documents = $stmt->fetchAll();

$scheme = isset($_SERVER['HTTPS']) ? 'https' : 'http';
$baseUrl = $scheme . '://' . $_SERVER['HTTP_HOST'] . dirname($_SERVER['SCRIPT_NAME']);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Dokumen Saya</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;margin:0;padding:2rem;display:flex;justify-content:center}
  .wrap{width:100%;max-width:720px}
  h1{font-size:1.4rem}
  .doc{background:#1e293b;border-radius:10px;padding:1rem 1.2rem;margin-top:1rem}
  .doc .name{font-weight:600}
  .doc .meta{color:#94a3b8;font-size:.8rem;margin-top:.2rem}
  .doc .actions{margin-top:.7rem;display:flex;gap:.6rem;flex-wrap:wrap}
  .btn{padding:.4rem .8rem;border-radius:6px;text-decoration:none;font-size:.8rem;border:none;cursor:pointer}
  .btn-download{background:#2563eb;color:#fff}
  .btn-copy{background:#334155;color:#f1f5f9}
  .btn-delete{background:#dc2626;color:#fff}
  .expired{color:#f87171;font-size:.75rem}
  .nav{margin-bottom:1rem}
  a.top{color:#93c5fd;font-size:.85rem;text-decoration:none}
  .empty{color:#64748b;margin-top:1.5rem}
</style>
</head>
<body>
<div class="wrap">
  <div class="nav">
    <a class="top" href="dashboard.php">← Dashboard</a> &nbsp;•&nbsp;
    <a class="top" href="upload_document.php">+ Upload Dokumen Baru</a>
  </div>
  <h1>📂 Dokumen Saya</h1>

  <?php if (empty($documents)): ?>
    <p class="empty">Belum ada dokumen yang dibagikan.</p>
  <?php endif; ?>

  <?php foreach ($documents as $doc):
      $isExpired = $doc['expires_at'] && strtotime($doc['expires_at']) < time();
      $shareLink = $baseUrl . '/share.php?token=' . $doc['share_token'];
      $displayName = decrypt_document_filename_only($doc);
  ?>
    <div class="doc">
      <div class="name">📄 <?= htmlspecialchars($displayName) ?></div>
      <div class="meta">
        <?= number_format($doc['file_size'] / 1024, 1) ?> KB &middot;
        diupload <?= htmlspecialchars($doc['created_at']) ?> &middot;
        diunduh <?= (int) $doc['download_count'] ?>x
        <?php if ($doc['expires_at']): ?>
          &middot; <span class="<?= $isExpired ? 'expired' : '' ?>">
            <?= $isExpired ? 'Kedaluwarsa' : 'Berlaku sampai' ?> <?= htmlspecialchars($doc['expires_at']) ?>
          </span>
        <?php endif; ?>
      </div>
      <div class="actions">
        <a class="btn btn-download" href="download_owner.php?id=<?= (int) $doc['id'] ?>">Unduh (tanpa password)</a>
        <button class="btn btn-copy" type="button" data-share-link="<?= htmlspecialchars($shareLink, ENT_QUOTES) ?>">Salin Link Bagikan</button>
        <form method="POST" style="display:inline" data-confirm="Hapus dokumen ini secara permanen?">
          <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
          <input type="hidden" name="delete_id" value="<?= (int) $doc['id'] ?>">
          <button class="btn btn-delete" type="submit">Hapus</button>
        </form>
      </div>
    </div>
  <?php endforeach; ?>
</div>

<script nonce="<?= htmlspecialchars(csp_nonce()) ?>">
// CSP ketat: tidak ada 'unsafe-inline', semua event listener didaftarkan di sini,
// bukan lewat atribut onclick="" di HTML.
document.querySelectorAll('[data-share-link]').forEach(function (btn) {
    btn.addEventListener('click', function () {
        navigator.clipboard.writeText(btn.getAttribute('data-share-link'))
            .then(function () { btn.textContent = 'Tersalin!'; })
            .catch(function () { btn.textContent = 'Gagal menyalin'; });
    });
});
document.querySelectorAll('form[data-confirm]').forEach(function (form) {
    form.addEventListener('submit', function (e) {
        if (!confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
        }
    });
});
</script>
</body>
</html>

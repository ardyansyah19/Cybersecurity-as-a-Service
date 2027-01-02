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

<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";

<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";
<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";

<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";

<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";

<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";
<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";

<?php

require_once __DIR__ . '/config.php';

$dummyUsers = [
    ['username' => 'admin_demo',   'email' => 'admin@demo.local', 'password' => 'P@ssw0rdKuat!123', 'role' => 'admin'],
    ['username' => 'budi_santoso', 'email' => 'budi@demo.local',  'password' => 'Budi#Aman2026',    'role' => 'user'],
    ['username' => 'siti_rahayu',  'email' => 'siti@demo.local',  'password' => 'Siti$Secure99',    'role' => 'user'],
];

foreach ($dummyUsers as $u) {
    // Argon2id lebih kuat dari bcrypt jika tersedia di server; fallback ke bcrypt.
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    $hash = password_hash($u['password'], $algo, ['cost' => 12]);

    $stmt = $pdo->prepare(
        "INSERT INTO users (username, email, password_hash, role, is_active)
         VALUES (:username, :email, :hash, :role, 1)
         ON DUPLICATE KEY UPDATE password_hash = :hash2, role = :role2"
    );
    $stmt->execute([
        ':username' => $u['username'],
        ':email'    => $u['email'],
        ':hash'     => $hash,
        ':role'     => $u['role'],
        ':hash2'    => $hash,
        ':role2'    => $u['role'],
    ]);

    echo "OK  : {$u['username']} -> password: {$u['password']}\n";
}

echo "\nSelesai. Silakan login dengan salah satu akun dummy di atas.\n";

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

$errors = [];
$success = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_registration_rate_limited($pdo)) {
        $errors[] = 'Terlalu banyak percobaan registrasi dari alamat ini. Coba lagi nanti.';
    } else {
        record_registration_attempt($pdo);
        $username = clean_input($_POST['username'] ?? '');
        $email    = filter_var(trim($_POST['email'] ?? ''), FILTER_SANITIZE_EMAIL);
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_valid_username($username)) {
            $errors[] = 'Username hanya boleh huruf, angka, underscore (3-30 karakter).';
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Format email tidak valid.';
        }
        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        }
        if ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        }

        if (empty($errors)) {
            // Cek duplikat dengan prepared statement (anti SQL injection)
            $check = $pdo->prepare('SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1');
            $check->execute([':u' => $username, ':e' => $email]);

            if ($check->fetch()) {
                $errors[] = 'Username atau email sudah terdaftar.';
            } else {
                $hash = hash_password($password);
                $stmt = $pdo->prepare(
                    'INSERT INTO users (username, email, password_hash, role, is_active)
                     VALUES (:u, :e, :h, "user", 1)'
                );
                $stmt->execute([':u' => $username, ':e' => $email, ':h' => $hash]);
                log_activity($pdo, (int) $pdo->lastInsertId(), 'REGISTER');
                $success = true;
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Registrasi Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.4rem;margin-bottom:1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#16a34a;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#15803d}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd}
</style>
</head>
<body>
  <div class="card">
    <h1>📝 Registrasi Akun</h1>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($success): ?>
      <div class="ok">Registrasi berhasil! Silakan <a href="login.php">login di sini</a>.</div>
    <?php else: ?>
      <form method="POST" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="username">Username</label>
        <input type="text" id="username" name="username" maxlength="30" required>

        <label for="email">Email</label>
        <input type="email" id="email" name="email" maxlength="100" required>

        <label for="password">Password</label>
        <input type="password" id="password" name="password" maxlength="100" required>

        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" maxlength="100" required>

        <button type="submit">Daftar</button>
      </form>
    <?php endif; ?>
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

$errors = [];
$success = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_registration_rate_limited($pdo)) {
        $errors[] = 'Terlalu banyak percobaan registrasi dari alamat ini. Coba lagi nanti.';
    } else {
        record_registration_attempt($pdo);
        $username = clean_input($_POST['username'] ?? '');
        $email    = filter_var(trim($_POST['email'] ?? ''), FILTER_SANITIZE_EMAIL);
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_valid_username($username)) {
            $errors[] = 'Username hanya boleh huruf, angka, underscore (3-30 karakter).';
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Format email tidak valid.';
        }
        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        }
        if ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        }

        if (empty($errors)) {
            // Cek duplikat dengan prepared statement (anti SQL injection)
            $check = $pdo->prepare('SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1');
            $check->execute([':u' => $username, ':e' => $email]);

            if ($check->fetch()) {
                $errors[] = 'Username atau email sudah terdaftar.';
            } else {
                $hash = hash_password($password);
                $stmt = $pdo->prepare(
                    'INSERT INTO users (username, email, password_hash, role, is_active)
                     VALUES (:u, :e, :h, "user", 1)'
                );
                $stmt->execute([':u' => $username, ':e' => $email, ':h' => $hash]);
                log_activity($pdo, (int) $pdo->lastInsertId(), 'REGISTER');
                $success = true;
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Registrasi Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.4rem;margin-bottom:1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#16a34a;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#15803d}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd}
</style>
</head>
<body>
  <div class="card">
    <h1>📝 Registrasi Akun</h1>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($success): ?>
      <div class="ok">Registrasi berhasil! Silakan <a href="login.php">login di sini</a>.</div>
    <?php else: ?>
      <form method="POST" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="username">Username</label>
        <input type="text" id="username" name="username" maxlength="30" required>

        <label for="email">Email</label>
        <input type="email" id="email" name="email" maxlength="100" required>

        <label for="password">Password</label>
        <input type="password" id="password" name="password" maxlength="100" required>

        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" maxlength="100" required>

        <button type="submit">Daftar</button>
      </form>
    <?php endif; ?>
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

$errors = [];
$success = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_registration_rate_limited($pdo)) {
        $errors[] = 'Terlalu banyak percobaan registrasi dari alamat ini. Coba lagi nanti.';
    } else {
        record_registration_attempt($pdo);
        $username = clean_input($_POST['username'] ?? '');
        $email    = filter_var(trim($_POST['email'] ?? ''), FILTER_SANITIZE_EMAIL);
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_valid_username($username)) {
            $errors[] = 'Username hanya boleh huruf, angka, underscore (3-30 karakter).';
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Format email tidak valid.';
        }
        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        }
        if ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        }

        if (empty($errors)) {
            // Cek duplikat dengan prepared statement (anti SQL injection)
            $check = $pdo->prepare('SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1');
            $check->execute([':u' => $username, ':e' => $email]);

            if ($check->fetch()) {
                $errors[] = 'Username atau email sudah terdaftar.';
            } else {
                $hash = hash_password($password);
                $stmt = $pdo->prepare(
                    'INSERT INTO users (username, email, password_hash, role, is_active)
                     VALUES (:u, :e, :h, "user", 1)'
                );
                $stmt->execute([':u' => $username, ':e' => $email, ':h' => $hash]);
                log_activity($pdo, (int) $pdo->lastInsertId(), 'REGISTER');
                $success = true;
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Registrasi Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.4rem;margin-bottom:1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#16a34a;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#15803d}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd}
</style>
</head>
<body>
  <div class="card">
    <h1>📝 Registrasi Akun</h1>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($success): ?>
      <div class="ok">Registrasi berhasil! Silakan <a href="login.php">login di sini</a>.</div>
    <?php else: ?>
      <form method="POST" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="username">Username</label>
        <input type="text" id="username" name="username" maxlength="30" required>

        <label for="email">Email</label>
        <input type="email" id="email" name="email" maxlength="100" required>

        <label for="password">Password</label>
        <input type="password" id="password" name="password" maxlength="100" required>

        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" maxlength="100" required>

        <button type="submit">Daftar</button>
      </form>
    <?php endif; ?>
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

$errors = [];
$success = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } elseif (is_registration_rate_limited($pdo)) {
        $errors[] = 'Terlalu banyak percobaan registrasi dari alamat ini. Coba lagi nanti.';
    } else {
        record_registration_attempt($pdo);
        $username = clean_input($_POST['username'] ?? '');
        $email    = filter_var(trim($_POST['email'] ?? ''), FILTER_SANITIZE_EMAIL);
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_valid_username($username)) {
            $errors[] = 'Username hanya boleh huruf, angka, underscore (3-30 karakter).';
        }
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $errors[] = 'Format email tidak valid.';
        }
        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        }
        if ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        }

        if (empty($errors)) {
            // Cek duplikat dengan prepared statement (anti SQL injection)
            $check = $pdo->prepare('SELECT id FROM users WHERE username = :u OR email = :e LIMIT 1');
            $check->execute([':u' => $username, ':e' => $email]);

            if ($check->fetch()) {
                $errors[] = 'Username atau email sudah terdaftar.';
            } else {
                $hash = hash_password($password);
                $stmt = $pdo->prepare(
                    'INSERT INTO users (username, email, password_hash, role, is_active)
                     VALUES (:u, :e, :h, "user", 1)'
                );
                $stmt->execute([':u' => $username, ':e' => $email, ':h' => $hash]);
                log_activity($pdo, (int) $pdo->lastInsertId(), 'REGISTER');
                $success = true;
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Registrasi Aman</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:340px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.4rem;margin-bottom:1rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#16a34a;color:#fff;font-weight:600;cursor:pointer}
  button:hover{background:#15803d}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd}
</style>
</head>
<body>
  <div class="card">
    <h1>📝 Registrasi Akun</h1>

    <?php foreach ($errors as $e): ?>
      <div class="err"><?= htmlspecialchars($e) ?></div>
    <?php endforeach; ?>

    <?php if ($success): ?>
      <div class="ok">Registrasi berhasil! Silakan <a href="login.php">login di sini</a>.</div>
    <?php else: ?>
      <form method="POST" autocomplete="off" novalidate>
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">

        <label for="username">Username</label>
        <input type="text" id="username" name="username" maxlength="30" required>

        <label for="email">Email</label>
        <input type="email" id="email" name="email" maxlength="100" required>

        <label for="password">Password</label>
        <input type="password" id="password" name="password" maxlength="100" required>

        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" maxlength="100" required>

        <button type="submit">Daftar</button>
      </form>
    <?php endif; ?>
  </div>
</body>
</html>

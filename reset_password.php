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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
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

$token = $_GET['token'] ?? $_POST['token'] ?? '';
$errors = [];
$success = false;

if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
    http_response_code(404);
    die('Link reset tidak valid.');
}

$tokenHash = hash('sha256', $token);

$stmt = $pdo->prepare(
    'SELECT prt.id, prt.user_id, prt.expires_at, prt.used, u.username
     FROM password_reset_tokens prt
     JOIN users u ON u.id = prt.user_id
     WHERE prt.token_hash = :hash LIMIT 1'
);
$stmt->execute([':hash' => $tokenHash]);
$resetRow = $stmt->fetch();

$isValid = $resetRow && !$resetRow['used'] && strtotime($resetRow['expires_at']) > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $isValid) {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid, silakan muat ulang halaman.';
    } else {
        $password = (string) ($_POST['password'] ?? '');
        $confirm  = (string) ($_POST['confirm_password'] ?? '');

        if (!is_strong_password($password)) {
            $errors[] = 'Password minimal 10 karakter dan mengandung huruf besar, kecil, angka, serta simbol.';
        } elseif ($password !== $confirm) {
            $errors[] = 'Konfirmasi password tidak cocok.';
        } else {
            $newHash = hash_password($password);
            $upd = $pdo->prepare('UPDATE users SET password_hash = :h, failed_attempts = 0, locked_until = NULL WHERE id = :id');
            $upd->execute([':h' => $newHash, ':id' => $resetRow['user_id']]);

            // Token sekali pakai -> langsung tandai used, dan batalkan token lain yang mungkin masih aktif
            $pdo->prepare('UPDATE password_reset_tokens SET used = 1 WHERE user_id = :uid')
                ->execute([':uid' => $resetRow['user_id']]);

            log_activity($pdo, (int) $resetRow['user_id'], 'PASSWORD_RESET_COMPLETED');
            $success = true;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Buat Password Baru</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;display:flex;justify-content:center;align-items:center;min-height:100vh;margin:0;padding:1rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:360px;box-shadow:0 10px 30px rgba(0,0,0,.4)}
  h1{color:#f1f5f9;font-size:1.3rem}
  label{color:#cbd5e1;font-size:.85rem;display:block;margin-top:.8rem}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.3rem;box-sizing:border-box}
  button{width:100%;margin-top:1.2rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  a{color:#93c5fd;font-size:.85rem}
</style>
</head>
<body>
  <div class="card">
    <h1>🔑 Buat Password Baru</h1>

    <?php if (!$isValid && !$success): ?>
      <div class="err">Link reset ini tidak valid, sudah dipakai, atau sudah kedaluwarsa. Silakan minta link baru.</div>
      <p style="margin-top:1rem;text-align:center"><a href="forgot_password.php">Minta link reset baru</a></p>
    <?php elseif ($success): ?>
      <div class="ok">✅ Password berhasil diubah. Silakan <a href="login.php">login</a> dengan password baru Anda.</div>
    <?php else: ?>
      <p style="color:#94a3b8;font-size:.85rem">Untuk akun: <b><?= htmlspecialchars($resetRow['username']) ?></b></p>

      <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>

      <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
        <input type="hidden" name="token" value="<?= htmlspecialchars($token) ?>">
        <label for="password">Password Baru</label>
        <input type="password" id="password" name="password" required>
        <label for="confirm_password">Konfirmasi Password</label>
        <input type="password" id="confirm_password" name="confirm_password" required>
        <button type="submit">Simpan Password Baru</button>
      </form>
    <?php endif; ?>
  </div>
</body>
</html>

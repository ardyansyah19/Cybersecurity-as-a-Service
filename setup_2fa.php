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
require_once __DIR__ . '/functions_2fa.php';
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_once __DIR__ . '/functions_2fa.php';
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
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
require_login();

$errors = [];
$success = null;

$stmt = $pdo->prepare('SELECT two_factor_enabled FROM users WHERE id = :id');
$stmt->execute([':id' => $_SESSION['user_id']]);
$is2faEnabled = (bool) $stmt->fetchColumn();

// ---- Proses NONAKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'disable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $stmt = $pdo->prepare('SELECT password_hash FROM users WHERE id = :id');
        $stmt->execute([':id' => $_SESSION['user_id']]);
        $hash = $stmt->fetchColumn();

        if (!verify_password((string) ($_POST['current_password'] ?? ''), $hash)) {
            $errors[] = 'Password saat ini salah.';
        } else {
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL WHERE id = :id');
            $upd->execute([':id' => $_SESSION['user_id']]);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_DISABLED');
            $is2faEnabled = false;
            $success = 'Two-Factor Authentication berhasil dinonaktifkan.';
        }
    }
}

// ---- Proses AKTIFKAN 2FA ----
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'enable') {
    if (!csrf_verify($_POST['csrf_token'] ?? null)) {
        $errors[] = 'Sesi tidak valid.';
    } else {
        $pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
        $code = clean_input($_POST['code'] ?? '');

        if (!$pendingSecret || !verify_totp($pendingSecret, $code)) {
            $errors[] = 'Kode verifikasi salah. Pastikan Anda memasukkan kode 6 digit terbaru dari aplikasi authenticator.';
        } else {
            $encrypted = encrypt_totp_secret($pendingSecret);
            $upd = $pdo->prepare('UPDATE users SET two_factor_enabled = 1, two_factor_secret = :s WHERE id = :id');
            $upd->execute([':s' => $encrypted, ':id' => $_SESSION['user_id']]);
            unset($_SESSION['pending_totp_secret']);
            log_activity($pdo, (int) $_SESSION['user_id'], '2FA_ENABLED');
            $is2faEnabled = true;
            $success = 'Two-Factor Authentication berhasil diaktifkan! Mulai sekarang login akan meminta kode dari aplikasi authenticator.';
        }
    }
}

// Siapkan secret baru (belum aktif) untuk ditampilkan sebagai QR/manual setup
if (!$is2faEnabled && empty($_SESSION['pending_totp_secret'])) {
    $_SESSION['pending_totp_secret'] = generate_totp_secret();
}
$pendingSecret = $_SESSION['pending_totp_secret'] ?? null;
$otpUri = $pendingSecret ? get_totp_uri($pendingSecret, $_SESSION['username']) : '';
// PENTING: QR code digenerate 100% di browser (client-side) memakai library lokal
// qrcode.min.js. JANGAN pernah kirim otpauth URI / secret 2FA ke API pihak ketiga
// (mis. api.qrserver.com) karena itu sama saja membocorkan secret ke server luar.
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Pengaturan 2FA</title>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>
  body{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;display:flex;justify-content:center;margin:0;padding:2rem}
  .card{background:#1e293b;padding:2rem;border-radius:12px;width:380px;text-align:center}
  h1{font-size:1.3rem}
  p{color:#94a3b8;font-size:.85rem;line-height:1.5}
  .secret{background:#0f172a;border:1px solid #334155;border-radius:6px;padding:.6rem;font-family:monospace;letter-spacing:.15rem;word-break:break-all;margin:.8rem 0}
  input{width:100%;padding:.6rem;border-radius:6px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;margin-top:.6rem;box-sizing:border-box;text-align:center}
  button{width:100%;margin-top:1rem;padding:.7rem;border:none;border-radius:6px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}
  .btn-danger{background:#dc2626}
  .err{background:#7f1d1d;color:#fecaca;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .ok{background:#14532d;color:#bbf7d0;padding:.6rem;border-radius:6px;margin-top:1rem;font-size:.85rem}
  .nav{margin-top:1.2rem}
  a{color:#93c5fd;font-size:.85rem;text-decoration:none}
  img{border-radius:8px;margin-top:.5rem;background:#fff;padding:8px}
</style>
</head>
<body>
<div class="card">
  <h1>🔐 Two-Factor Authentication</h1>

  <?php foreach ($errors as $e): ?><div class="err"><?= htmlspecialchars($e) ?></div><?php endforeach; ?>
  <?php if ($success): ?><div class="ok"><?= htmlspecialchars($success) ?></div><?php endif; ?>

  <?php if ($is2faEnabled): ?>
    <p>2FA sedang <b style="color:#4ade80">AKTIF</b> di akun Anda.</p>
    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="disable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan password untuk menonaktifkan:</label>
      <input type="password" name="current_password" required>
      <button class="btn-danger" type="submit">Nonaktifkan 2FA</button>
    </form>
  <?php else: ?>
    <p>Buka aplikasi authenticator (Google Authenticator / Microsoft Authenticator / Authy), pilih <b>"Masukkan kunci setup"/"Enter setup key"</b> secara manual, lalu masukkan kode di bawah ini:</p>
    <div class="secret"><?= htmlspecialchars($pendingSecret) ?></div>
    <p style="font-size:.75rem">Tipe: Time-based &middot; Akun: <?= htmlspecialchars($_SESSION['username']) ?> &middot; Issuer: SecureLoginApp</p>

    <form method="POST">
      <input type="hidden" name="csrf_token" value="<?= htmlspecialchars(csrf_token()) ?>">
      <input type="hidden" name="action" value="enable">
      <label style="font-size:.8rem;color:#cbd5e1;display:block;text-align:left;margin-top:1rem">Masukkan kode 6 digit untuk konfirmasi:</label>
      <input type="text" name="code" inputmode="numeric" maxlength="6" required placeholder="000000">
      <button type="submit">Aktifkan 2FA</button>
    </form>
  <?php endif; ?>

  <div class="nav"><a href="dashboard.php">← Dashboard</a></div>
</div>
</body>
</html>

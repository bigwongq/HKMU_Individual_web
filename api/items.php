<?php
require __DIR__ . '/db.php';
$action = $_GET['action'] ?? ($_POST['action'] ?? '');
$input = json_decode(file_get_contents('php://input'), true);
if (!$input) $input = [];
if ($action === 'list') {
  $res = $mysqli->query("SELECT id, src, title, description, uploader, uploaded_at FROM items ORDER BY uploaded_at DESC");
  $out = [];
  while ($row = $res->fetch_assoc()) $out[] = $row;
  json_out(["items" => $out]);
}
if ($action === 'vuln_search') {
  if (!vuln_mode()) {
    http_response_code(404);
    json_out(["error" => "disabled"]);
  }
  $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
  // 僅在 level>=3 時 sqlmap 會嘗試 User-Agent 注入
  $sql = "SELECT id, src, title, description, uploader, uploaded_at FROM items WHERE title='" . $ua . "' OR description='" . $ua . "' ORDER BY uploaded_at DESC";
  $res = $mysqli->query($sql);
  $out = [];
  if ($res) {
    while ($row = $res->fetch_assoc()) $out[] = $row;
  }
  json_out(["items" => $out, "sql" => $sql]);
}
if ($action === 'create') {
  require_auth();
  $title = trim($_POST['title'] ?? ($input['title'] ?? ''));
  $description = trim($_POST['description'] ?? ($input['description'] ?? ''));
  $id = substr(bin2hex(random_bytes(16)), 0, 24);
  $ts = time() * 1000;
  $uploadDir = __DIR__ . '/../uploads';
  if (!is_dir($uploadDir) && !mkdir($uploadDir, 0775, true)) {
    http_response_code(500);
    json_out(["error" => "write_denied"]);
  }
  $ext = 'jpg';
  $path = $uploadDir . '/' . $id . '.' . $ext;
  $src_rel = 'uploads/' . $id . '.' . $ext;
  $saved = false;
  if (isset($_FILES['image'])) {
    $err = $_FILES['image']['error'] ?? UPLOAD_ERR_NO_FILE;
    if ($err === UPLOAD_ERR_OK && is_uploaded_file($_FILES['image']['tmp_name'])) {
      $type = $_FILES['image']['type'] ?? '';
      if (!$type) {
        $fi = @finfo_open(FILEINFO_MIME_TYPE);
        if ($fi) {
          $type = @finfo_file($fi, $_FILES['image']['tmp_name']) ?: '';
          @finfo_close($fi);
        }
      }
      $map = ['image/jpeg' => 'jpg', 'image/png' => 'png', 'image/webp' => 'webp', 'image/gif' => 'gif'];
      $ext = $map[$type] ?? 'jpg';
      $path = $uploadDir . '/' . $id . '.' . $ext;
      $src_rel = 'uploads/' . $id . '.' . $ext;
      $saved = move_uploaded_file($_FILES['image']['tmp_name'], $path);
    } else if ($err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE) {
      http_response_code(413);
      json_out(["error" => "too_large"]);
    }
  }
  if (!$saved) {
    $dataUrl = $_POST['image_data'] ?? ($input['image_data'] ?? '');
    if (strpos($dataUrl, 'base64,') !== false) {
      $parts = explode('base64,', $dataUrl);
      $meta = $parts[0];
      $base64 = $parts[1];
      if (preg_match('/data:image\/(jpeg|png|webp|gif)/i', $meta, $m)) {
        $ext = strtolower($m[1]) === 'jpeg' ? 'jpg' : strtolower($m[1]);
      }
      $path = $uploadDir . '/' . $id . '.' . $ext;
      $src_rel = 'uploads/' . $id . '.' . $ext;
      $bin = base64_decode($base64);
      $saved = file_put_contents($path, $bin) !== false;
    }
  }
  if (!$saved) {
    http_response_code(400);
    json_out(["error" => "image_required"]);
  }
  $stmt = $mysqli->prepare("INSERT INTO items (id, src, title, description, uploader, uploaded_at) VALUES (?,?,?,?,?,?)");
  $u = $_SESSION['user'];
  $stmt->bind_param('sssssi', $id, $src_rel, $title, $description, $u, $ts);
  $stmt->execute();
  json_out(["ok" => true, "item" => ["id" => $id, "src" => $src_rel, "title" => $title, "description" => $description, "uploader" => $u, "uploaded_at" => $ts]]);
}
if ($action === 'img') {
  $id = trim($_GET['id'] ?? '');
  if ($id === '') {
    http_response_code(400);
    exit;
  }
  $stmt = $mysqli->prepare("SELECT src FROM items WHERE id=? LIMIT 1");
  $stmt->bind_param('s', $id);
  $stmt->execute();
  $r = $stmt->get_result();
  if (!$r || !$r->num_rows) {
    http_response_code(404);
    exit;
  }
  $row = $r->fetch_assoc();
  $file = __DIR__ . '/../' . $row['src'];
  if (!is_file($file)) {
    $dir = __DIR__ . '/../uploads';
    $candidates = [
      $dir . '/' . $id . '.jpg',
      $dir . '/' . $id . '.jpeg',
      $dir . '/' . $id . '.png',
      $dir . '/' . $id . '.webp',
      $dir . '/' . $id . '.gif'
    ];
    $found = '';
    foreach ($candidates as $p) {
      if (is_file($p)) {
        $found = $p;
        break;
      }
    }
    if ($found) {
      $file = $found;
      $rel = 'uploads/' . basename($found);
      $stmt2 = $mysqli->prepare("UPDATE items SET src=? WHERE id=?");
      $stmt2->bind_param('ss', $rel, $id);
      $stmt2->execute();
    }
  }
  if (!is_file($file)) {
    http_response_code(404);
    exit;
  }
  $fi = @finfo_open(FILEINFO_MIME_TYPE);
  $type = 'image/jpeg';
  if ($fi) {
    $type = @finfo_file($fi, $file) ?: $type;
    @finfo_close($fi);
  }
  if (function_exists('header_remove')) {
    @header_remove('Content-Type');
  }
  header('Content-Type: ' . $type);
  header('Content-Length: ' . filesize($file));
  readfile($file);
  exit;
}
if ($action === 'delete') {
  require_auth();
  $id = trim($input['id'] ?? ($_POST['id'] ?? ''));
  $stmt = $mysqli->prepare("SELECT uploader, src FROM items WHERE id=? LIMIT 1");
  $stmt->bind_param('s', $id);
  $stmt->execute();
  $r = $stmt->get_result();
  if (!$r || !$r->num_rows) {
    http_response_code(404);
    json_out(["error" => "not_found"]);
  }
  $row = $r->fetch_assoc();
  if (!is_admin() && $row['uploader'] !== $_SESSION['user']) {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $stmt = $mysqli->prepare("DELETE FROM items WHERE id=?");
  $stmt->bind_param('s', $id);
  $stmt->execute();
  $file = __DIR__ . '/../' . $row['src'];
  if (is_file($file)) @unlink($file);
  json_out(["ok" => true]);
}
http_response_code(404);
json_out(["error" => "unknown_action"]);

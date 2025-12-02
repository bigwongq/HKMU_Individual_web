<?php
require __DIR__ . '/db.php';
$action = $_GET['action'] ?? ($_POST['action'] ?? '');
$input = json_decode(file_get_contents('php://input'), true);
if (!$input) $input = [];
if ($action === 'list') {
  $item = trim($_GET['item_id'] ?? ($_POST['item_id'] ?? ''));
  $ttl = 2 * 24 * 60 * 60 * 1000;
  $now = time() * 1000;
  $stmt = $mysqli->prepare("SELECT id,item_id,name,text,at,retracted_at FROM comments WHERE item_id=? ORDER BY at DESC");
  $stmt->bind_param('s', $item);
  $stmt->execute();
  $res = $stmt->get_result();
  $out = [];
  while ($row = $res->fetch_assoc()) {
    if ($row['retracted_at'] && ($now - (int)$row['retracted_at']) > $ttl) continue;
    $out[] = $row;
  }
  json_out(["comments" => $out]);
}
if ($action === 'vuln_list') {
  if (!vuln_mode()) {
    http_response_code(404);
    json_out(["error" => "disabled"]);
  }
  $ref = $_SERVER['HTTP_REFERER'] ?? '';
  // 僅在 level>=3 時 sqlmap 會嘗試 Referer 注入
  $sql = "SELECT id,item_id,name,text,at,retracted_at FROM comments WHERE name='" . $ref . "' OR text='" . $ref . "' ORDER BY at DESC";
  $res = $mysqli->query($sql);
  $out = [];
  if ($res) {
    while ($row = $res->fetch_assoc()) $out[] = $row;
  }
  json_out(["comments" => $out, "sql" => $sql]);
}
if ($action === 'add') {
  require_auth();
  $item = trim($input['item_id'] ?? ($_POST['item_id'] ?? ''));
  $text = trim($input['text'] ?? ($_POST['text'] ?? ''));
  if ($item === '') {
    http_response_code(400);
    json_out(["error" => "invalid"]);
  }
  $stmt = $mysqli->prepare("INSERT INTO comments (item_id,name,text,at) VALUES (?,?,?,?)");
  $name = $_SESSION['user'];
  $ts = time() * 1000;
  $stmt->bind_param('sssi', $item, $name, $text, $ts);
  $stmt->execute();
  json_out(["ok" => true]);
}
if ($action === 'retract') {
  require_auth();
  $id = (int)($input['id'] ?? ($_POST['id'] ?? 0));
  $stmt = $mysqli->prepare("SELECT name FROM comments WHERE id=? LIMIT 1");
  $stmt->bind_param('i', $id);
  $stmt->execute();
  $r = $stmt->get_result();
  if (!$r || !$r->num_rows) {
    http_response_code(404);
    json_out(["error" => "not_found"]);
  }
  $row = $r->fetch_assoc();
  if (!is_admin() && $row['name'] !== $_SESSION['user']) {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $ts = time() * 1000;
  $stmt = $mysqli->prepare("UPDATE comments SET retracted_at=? WHERE id=?");
  $stmt->bind_param('ii', $ts, $id);
  $stmt->execute();
  json_out(["ok" => true]);
}
if ($action === 'delete') {
  require_auth();
  $id = (int)($input['id'] ?? ($_POST['id'] ?? 0));
  if (!is_admin()) {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $stmt = $mysqli->prepare("DELETE FROM comments WHERE id=?");
  $stmt->bind_param('i', $id);
  $stmt->execute();
  json_out(["ok" => true]);
}
http_response_code(404);
json_out(["error" => "unknown_action"]);

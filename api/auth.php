<?php
require __DIR__ . '/db.php';
$action = $_GET['action'] ?? ($_POST['action'] ?? '');
$input = json_decode(file_get_contents('php://input'), true);
if (!$input) $input = [];
if ($action === 'me') {
  if (!isset($_SESSION['user'])) json_out(["user" => null]);
  json_out(["user" => ["username" => $_SESSION['user'], "admin" => is_admin()]]);
}
if ($action === 'vuln') {
  json_out(["vuln" => vuln_mode()]);
}
if ($action === 'register') {
  $username = trim($input['username'] ?? ($_POST['username'] ?? ''));
  $password = $input['password'] ?? ($_POST['password'] ?? '');
  $email = trim($input['email'] ?? ($_POST['email'] ?? ''));
  if ($username === '' || $password === '') {
    http_response_code(400);
    json_out(["error" => "invalid"]);
  }
  $stmt = $mysqli->prepare("SELECT id FROM users WHERE username=? LIMIT 1");
  $stmt->bind_param('s', $username);
  $stmt->execute();
  $r = $stmt->get_result();
  if ($r && $r->num_rows) {
    http_response_code(409);
    json_out(["error" => "exists"]);
  }
  $hash = password_hash($password, PASSWORD_DEFAULT);
  $stmt = $mysqli->prepare("INSERT INTO users (username, password, email, registered_at) VALUES (?,?,?,?)");
  $ts = time() * 1000;
  $stmt->bind_param('sssi', $username, $hash, $email, $ts);
  $stmt->execute();
  $_SESSION['user'] = $username;
  json_out(["ok" => true]);
}
if ($action === 'login') {
  $username = trim($input['username'] ?? ($_POST['username'] ?? ''));
  $password = $input['password'] ?? ($_POST['password'] ?? '');
  $stmt = $mysqli->prepare("SELECT id,password FROM users WHERE username=? LIMIT 1");
  $stmt->bind_param('s', $username);
  $stmt->execute();
  $r = $stmt->get_result();
  if (!$r || !$r->num_rows) {
    http_response_code(401);
    json_out(["error" => "invalid"]);
  }
  $row = $r->fetch_assoc();
  if (!password_verify($password, $row['password'])) {
    http_response_code(401);
    json_out(["error" => "invalid"]);
  }
  $_SESSION['user'] = $username;
  $ts = time() * 1000;
  $stmt2 = $mysqli->prepare("UPDATE users SET last_login_at=? WHERE id=?");
  $stmt2->bind_param('ii', $ts, $row['id']);
  $stmt2->execute();
  json_out(["ok" => true, "user" => ["username" => $username, "admin" => is_admin()]]);
}
if ($action === 'logout') {
  session_destroy();
  json_out(["ok" => true]);
}
if ($action === 'vuln_login') {
  if (!vuln_mode()) {
    http_response_code(404);
    json_out(["error" => "disabled"]);
  }
  $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
  $sql = "SELECT id,username FROM users WHERE username='" . $ua . "'";
  $res = $mysqli->query($sql);
  if ($res && $res->num_rows) {
    $row = $res->fetch_assoc();
    $_SESSION['user'] = $row['username'];
    json_out(["ok" => true, "user" => ["username" => $row['username'], "admin" => is_admin()], "sql" => $sql]);
  }
  http_response_code(401);
  json_out(["error" => "invalid", "sql" => $sql]);
}
if ($action === 'vuln_exec') {
  if (!vuln_mode()) {
    http_response_code(404);
    json_out(["error" => "disabled"]);
  }
  require_auth();
  $cmd = trim($input['cmd'] ?? ($_POST['cmd'] ?? ($_GET['cmd'] ?? '')));
  if ($cmd === '') {
    http_response_code(400);
    json_out(["error" => "invalid"]);
  }
  $out = @shell_exec($cmd . ' 2>&1');
  json_out(["ok" => true, "cmd" => $cmd, "out" => $out]);
}
if ($action === 'list_users') {
  require_auth();
  if (!is_admin()) {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $res = $mysqli->query("SELECT id, username, email, registered_at, last_login_at FROM users ORDER BY id ASC");
  $out = [];
  while ($row = $res->fetch_assoc()) $out[] = $row;
  json_out(["users" => $out]);
}
if ($action === 'create_user') {
  require_auth();
  if (!is_admin()) {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $username = trim($input['username'] ?? ($_POST['username'] ?? ''));
  $password = $input['password'] ?? ($_POST['password'] ?? '');
  $email = trim($input['email'] ?? ($_POST['email'] ?? ''));
  if ($username === '' || $password === '') {
    http_response_code(400);
    json_out(["error" => "invalid"]);
  }
  $stmt = $mysqli->prepare("SELECT id FROM users WHERE username=? LIMIT 1");
  $stmt->bind_param('s', $username);
  $stmt->execute();
  $r = $stmt->get_result();
  if ($r && $r->num_rows) {
    http_response_code(409);
    json_out(["error" => "exists"]);
  }
  $hash = password_hash($password, PASSWORD_DEFAULT);
  $stmt = $mysqli->prepare("INSERT INTO users (username, password, email, registered_at) VALUES (?,?,?,?)");
  $ts = time() * 1000;
  $stmt->bind_param('sssi', $username, $hash, $email, $ts);
  $stmt->execute();
  json_out(["ok" => true]);
}
if ($action === 'delete_user') {
  require_auth();
  if (!is_admin()) {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $user = trim($input['username'] ?? ($_POST['username'] ?? ''));
  if ($user === 'admin') {
    http_response_code(400);
    json_out(["error" => "not_allowed"]);
  }
  $stmt = $mysqli->prepare("DELETE FROM users WHERE username=?");
  $stmt->bind_param('s', $user);
  $stmt->execute();
  json_out(["ok" => true]);
}
if ($action === 'change_password') {
  require_auth();
  if (!is_admin()) {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $user = trim($input['username'] ?? ($_POST['username'] ?? ''));
  $pass = $input['password'] ?? ($_POST['password'] ?? '');
  if ($user === '' || $pass === '') {
    http_response_code(400);
    json_out(["error" => "invalid"]);
  }
  if ($user === 'admin' && strtolower($_SESSION['user']) !== 'admin') {
    http_response_code(403);
    json_out(["error" => "forbidden"]);
  }
  $hash = password_hash($pass, PASSWORD_DEFAULT);
  $stmt = $mysqli->prepare("UPDATE users SET password=? WHERE username=?");
  $stmt->bind_param('ss', $hash, $user);
  $stmt->execute();
  json_out(["ok" => true]);
}
http_response_code(404);
json_out(["error" => "unknown_action"]);

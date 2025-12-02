<?php
header('Content-Type: application/json');
$host = getenv('DB_HOST') ?: 'db';
$user = getenv('DB_USER') ?: 'ctfuser';
$pass = getenv('DB_PASS') ?: 'ctfpass';
$name = getenv('DB_NAME') ?: 'ctflab';
$mysqli = new mysqli($host, $user, $pass, $name);
if ($mysqli->connect_errno) {
  http_response_code(500);
  echo json_encode(["error" => "db_error"]);
  exit;
}
$mysqli->set_charset('utf8mb4');
session_start();
$mysqli->query("CREATE TABLE IF NOT EXISTS users (id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(64) UNIQUE, password VARCHAR(255), email VARCHAR(255), registered_at BIGINT, last_login_at BIGINT)");
$mysqli->query("CREATE TABLE IF NOT EXISTS items (id VARCHAR(64) PRIMARY KEY, src VARCHAR(255), title VARCHAR(255), description TEXT, uploader VARCHAR(64), uploaded_at BIGINT)");
$mysqli->query("CREATE TABLE IF NOT EXISTS comments (id INT AUTO_INCREMENT PRIMARY KEY, item_id VARCHAR(64), name VARCHAR(64), text TEXT, at BIGINT, retracted_at BIGINT DEFAULT NULL)");
function col_exists($t, $c)
{
  global $mysqli, $name;
  $stmt = $mysqli->prepare("SELECT COUNT(*) FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=? AND TABLE_NAME=? AND COLUMN_NAME=?");
  $stmt->bind_param('sss', $name, $t, $c);
  $stmt->execute();
  $r = $stmt->get_result();
  $row = $r->fetch_row();
  return (int)$row[0] > 0;
}
if (!col_exists('users', 'password')) {
  $mysqli->query("ALTER TABLE users ADD COLUMN password VARCHAR(255) AFTER username");
}
if (!col_exists('users', 'email')) {
  $mysqli->query("ALTER TABLE users ADD COLUMN email VARCHAR(255)");
}
if (!col_exists('users', 'registered_at')) {
  $mysqli->query("ALTER TABLE users ADD COLUMN registered_at BIGINT");
}
if (!col_exists('users', 'last_login_at')) {
  $mysqli->query("ALTER TABLE users ADD COLUMN last_login_at BIGINT");
}
if (!col_exists('items', 'uploaded_at')) {
  if (col_exists('items', 'uploadedAt')) {
    $mysqli->query("ALTER TABLE items ADD COLUMN uploaded_at BIGINT");
    $mysqli->query("UPDATE items SET uploaded_at=uploadedAt");
  } else {
    $mysqli->query("ALTER TABLE items ADD COLUMN uploaded_at BIGINT");
  }
}
if (!col_exists('comments', 'retracted_at')) {
  if (col_exists('comments', 'retractedAt')) {
    $mysqli->query("ALTER TABLE comments ADD COLUMN retracted_at BIGINT DEFAULT NULL");
    $mysqli->query("UPDATE comments SET retracted_at=retractedAt");
  } else {
    $mysqli->query("ALTER TABLE comments ADD COLUMN retracted_at BIGINT DEFAULT NULL");
  }
}
$res = $mysqli->query("SELECT 1 FROM users WHERE username='admin' LIMIT 1");
if (!$res || !$res->num_rows) {
  $stmt = $mysqli->prepare("INSERT INTO users (username, password, email, registered_at) VALUES (?,?,?,?)");
  $u = 'admin';
  $p = password_hash('admin', PASSWORD_DEFAULT);
  $e = '';
  $ts = time() * 1000;
  $stmt->bind_param('sssi', $u, $p, $e, $ts);
  $stmt->execute();
} else {
  $res2 = $mysqli->query("SELECT id,password FROM users WHERE username='admin' LIMIT 1");
  if ($res2 && $res2->num_rows) {
    $row = $res2->fetch_assoc();
    if (!$row['password']) {
      $hp = password_hash('admin', PASSWORD_DEFAULT);
      $stmt = $mysqli->prepare("UPDATE users SET password=? WHERE id=?");
      $stmt->bind_param('si', $hp, $row['id']);
      $stmt->execute();
    }
  }
}
function json_out($d)
{
  echo json_encode($d);
  exit;
}
function require_auth()
{
  if (!isset($_SESSION['user'])) {
    http_response_code(401);
    json_out(["error" => "unauthorized"]);
  }
}
function is_admin()
{
  return isset($_SESSION['user']) && strtolower($_SESSION['user']) === 'admin';
}
function vuln_mode()
{
  $v = getenv('VULN_MODE');
  return $v === '1';
}

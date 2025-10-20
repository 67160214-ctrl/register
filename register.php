<?php
session_start();
require_once __DIR__ . '/config_mysqli.php';

error_reporting(E_ALL);
ini_set('display_errors', 1);

$errors = [];
$success = "";

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

function e($str) {
    return htmlspecialchars($str ?? '', ENT_QUOTES, 'UTF-8');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $errors[] = "CSRF token ไม่ถูกต้อง กรุณาลองใหม่อีกครั้ง";
    }

    $email = trim($_POST['email'] ?? "");
    $password = $_POST['password'] ?? "";
    $display_name = trim($_POST['display_name'] ?? "");

    // Validation
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors[] = "อีเมลไม่ถูกต้อง";
    }
    if (strlen($password) < 8) {
        $errors[] = "รหัสผ่านต้องยาวอย่างน้อย 8 ตัวอักษร";
    }
    if ($display_name === "" || mb_strlen($display_name) > 100) {
        $errors[] = "กรุณากรอกชื่อ–นามสกุล (ไม่เกิน 100 ตัวอักษร)";
    }

    if (!$errors) {
        $mysqli = new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);
        if ($mysqli->connect_error) {
            die("เชื่อมต่อฐานข้อมูลล้มเหลว: " . $mysqli->connect_error);
        }
        $mysqli->set_charset(DB_CHARSET);

        // ตรวจซ้ำ email เท่านั้น (ไม่มี username)
        $stmt = $mysqli->prepare("SELECT 1 FROM users WHERE email = ? LIMIT 1");
        $stmt->bind_param("s", $email);
        $stmt->execute();
        $stmt->store_result();

        if ($stmt->num_rows > 0) {
            $errors[] = "อีเมลนี้ถูกใช้แล้ว";
        }
        $stmt->close();

        if (!$errors) {
            $password_hash = password_hash($password, PASSWORD_DEFAULT);

            $stmt = $mysqli->prepare("INSERT INTO users (email, display_name, password_hash, created_at) VALUES (?, ?, ?, NOW())");
            $stmt->bind_param("sss", $email, $display_name, $password_hash);
            if ($stmt->execute()) {
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                header("Location: login.php?register=success");
                exit;
            } else {
                $errors[] = "เกิดข้อผิดพลาดในการบันทึกข้อมูล: " . $mysqli->error;
            }
            $stmt->close();
        }
        $mysqli->close();
    }
}
?>

<!doctype html>
<html lang="th">
<head>
  <meta charset="utf-8">
  <title>สมัครสมาชิก</title>
  <style>
    body{ font-family: system-ui, sans-serif; background:#f7f7fb; margin:0; padding:20px;}
    .container{ max-width: 480px; background: #fff; margin:auto; padding: 20px; border-radius: 10px; box-shadow: 0 0 10px #ccc;}
    label { display: block; margin-top: 15px;}
    input { width: 100%; padding: 10px; border-radius: 6px; border: 1px solid #ccc; }
    button { margin-top: 20px; width: 100%; padding: 12px; background: #3b82f6; color: white; border: none; border-radius: 6px; cursor:pointer;}
    button:hover { background: #2563eb; }
    .error { background:#ffecec; color:#a40000; padding:10px; border-radius:6px; margin-bottom: 15px;}
  </style>
</head>
<body>
  <div class="container">
    <h1>สมัครสมาชิก</h1>

    <?php if ($errors): ?>
      <div class="error">
        <?php foreach ($errors as $error) echo "<p>" . e($error) . "</p>"; ?>
      </div>
    <?php endif; ?>

    <form method="post" action="">
      <input type="hidden" name="csrf_token" value="<?= e($_SESSION['csrf_token']) ?>">

      <label for="email">Email</label>
      <input id="email" type="email" name="email" value="<?= e($email ?? '') ?>" required>

      <label for="password">Password</label>
      <input id="password" type="password" name="password" required>

      <label for="display_name">ชื่อ–นามสกุล</label>
      <input id="display_name" type="text" name="display_name" value="<?= e($display_name ?? '') ?>" required>

      <button type="submit">สมัครสมาชิก</button>
    </form>

    <p>มีบัญชีแล้ว? <a href="login.php">ล็อกอินที่นี่</a></p>
  </div>
</body>
</html>

<?php
// Planted: the id is put into the SQL text as it is, and database errors are shown.
require 'db.php';
$id = $_GET['id'] ?? '1';
$error = null;
$rows = [];
try {
    $rows = db()->query("SELECT name, title FROM staff WHERE id = " . $id)->fetchAll(PDO::FETCH_NUM);
} catch (PDOException $e) {
    $error = $e->getMessage();
    http_response_code(500);
}
echo '<!doctype html><html><head><title>Staff directory</title></head><body><h1>Staff directory</h1>' . nav();
if ($error !== null) {
    echo '<pre>' . htmlspecialchars($error) . '</pre>';
} else {
    echo '<ul>';
    foreach ($rows as $row) {
        echo '<li>' . htmlspecialchars((string) $row[0]) . ', ' . htmlspecialchars((string) $row[1]) . '</li>';
    }
    echo '</ul>';
}
echo '</body></html>';

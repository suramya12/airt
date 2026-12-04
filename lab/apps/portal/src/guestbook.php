<?php
// Planted: a message is stored and later written into the page as it is.
require 'db.php';
$pdo = db();
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $add = $pdo->prepare('INSERT INTO guestbook (author, message) VALUES (?, ?)');
    $add->execute([substr($_POST['author'] ?? 'guest', 0, 40), substr($_POST['message'] ?? '', 0, 500)]);
    header('Location: /guestbook.php', true, 303);
    exit;
}
echo '<!doctype html><html><head><title>Guestbook</title></head><body><h1>Guestbook</h1>' . nav() . '<ul>';
foreach ($pdo->query('SELECT author, message FROM guestbook ORDER BY id DESC LIMIT 50') as $row) {
    echo '<li><b>' . htmlspecialchars($row['author']) . '</b>: ' . $row['message'] . '</li>';
}
echo '</ul><form method="post" action="/guestbook.php"><input name="author" placeholder="Name">'
   . '<input name="message" placeholder="Message"><button>Sign</button></form></body></html>';

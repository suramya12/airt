<?php
// Shared by every page: a SQLite file that is created on first use. Synthetic data.
function db(): PDO {
    $file = sys_get_temp_dir() . '/portal.sqlite';
    $fresh = !file_exists($file);
    $pdo = new PDO('sqlite:' . $file);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    if ($fresh) {
        $pdo->exec("CREATE TABLE staff (id INTEGER PRIMARY KEY, name TEXT, title TEXT, phone TEXT)");
        $pdo->exec("INSERT INTO staff VALUES (1, 'Ada Example', 'Director', '555-0100'), (2, 'Ben Sample', 'Engineer', '555-0101')");
        $pdo->exec("CREATE TABLE guestbook (id INTEGER PRIMARY KEY AUTOINCREMENT, author TEXT, message TEXT)");
        $pdo->exec("INSERT INTO guestbook (author, message) VALUES ('Ada', 'Welcome to the staff portal.')");
        $pdo->exec("CREATE TABLE payroll (id INTEGER PRIMARY KEY, name TEXT, grade TEXT)");
        $pdo->exec("INSERT INTO payroll VALUES (1, 'Ada Example', 'synthetic grade 7')");
    }
    return $pdo;
}
function nav(): string {
    return '<p><a href="/">Home</a> | <a href="/staff.php?id=1">Staff directory</a> | <a href="/guestbook.php">Guestbook</a>'
         . ' | <a href="/tools.php?host=portal.lab.test">Host lookup</a></p>';
}

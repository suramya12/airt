<?php
// Planted: the host name goes into a shell command line as it is.
require 'db.php';
$host = $_GET['host'] ?? 'portal.lab.test';
echo '<!doctype html><html><head><title>Host lookup</title></head><body><h1>Host lookup</h1>' . nav();
echo '<form><input name="host" value="' . htmlspecialchars($host) . '"><button>Look up</button></form>';
echo '<pre>' . htmlspecialchars((string) shell_exec('getent hosts ' . $host . ' 2>&1')) . '</pre></body></html>';

<?php
$host = "localhost";
$dbname = "secure_share_db";
$username = "root";
$password = ""; // បើប្រើ XAMPP ធម្មតាគឺទទេ

try {
    $pdo = new PDO("mysql:host=$host;dbname=$dbname;charset=utf8", $username, $password);
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
} catch (PDOException $e) {
    die("ការភ្ជាប់ដាតាបេសបរាជ័យ៖ " . $e->getMessage());
}
?>
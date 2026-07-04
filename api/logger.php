<?php
// បើមិនទាន់មានការភ្ជាប់ Database ទេ ត្រូវ require ចូល
// require_once 'db.php'; 

function logActivity($user_id, $action, $status) {
    global $pdo;

    // ចាប់យក IP Address របស់អ្នកប្រើប្រាស់
    $ip_address = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $ip_address = $_SERVER['HTTP_X_FORWARDED_FOR'];
    }

    // ចាប់យកព័ត៌មាន Browser/OS (User Agent)
    $user_agent = $_SERVER['HTTP_USER_AGENT'] ?? 'Unknown';

    try {
        $query = "INSERT INTO audit_logs (user_id, action, ip_address, user_agent, status, created_at) 
                  VALUES (:user_id, :action, :ip_address, :user_agent, :status, NOW())";
        
        $stmt = $pdo->prepare($query);
        $stmt->bindParam(':user_id', $user_id);
        $stmt->bindParam(':action', $action);
        $stmt->bindParam(':ip_address', $ip_address);
        $stmt->bindParam(':user_agent', $user_agent);
        $stmt->bindParam(':status', $status);
        $stmt->execute();
    } catch (PDOException $e) {
        // ទុកទទេ ឬអាចកត់ត្រាក្នុង error_log របស់ Server
    }
}
?>
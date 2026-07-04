<?php
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json; charset=UTF-8");
include_once 'db.php'; // កែសម្រួលតាមទីតាំងជាក់ស្តែងរបស់ប្អូន

try {
    // ទាញយក Log ទាំងអស់ ដោយរៀបពីថ្មីបំផុតទៅចាស់បំផុត និងទាញឈ្មោះអ្នកប្រើប្រាស់មកជាមួយ
    $query = "SELECT l.*, u.username FROM audit_logs l 
              LEFT JOIN users u ON l.user_id = u.id 
              ORDER BY l.created_at DESC";
    
    $stmt = $pdo->prepare($query);
    $stmt->execute();
    $logs = $stmt->fetchAll(PDO::FETCH_ASSOC);

    echo json_encode(["status" => "success", "data" => $logs]);
} catch (PDOException $e) {
    echo json_encode(["status" => "error", "message" => $e->getMessage()]);
}
?>
<?php
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json; charset=UTF-8");
header("Access-Control-Allow-Methods: POST");
header("Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Headers, Authorization, X-Requested-With");

include_once '../config/db.php'; // ភ្ជាប់ដាតាបេសរបស់ប្អូន
include_once 'logger.php';       // ហៅកូដសម្រាប់ចាប់សកម្មភាព (Audit Logs)

$data = json_decode(file_get_contents("php://input"));

if (!empty($data->username) && !empty($data->password)) {
    try {
        // ស្វែងរកអ្នកប្រើប្រាស់តាមរយៈ Username
        $query = "SELECT id, username, password_hash FROM users WHERE username = :username LIMIT 1";
        $stmt = $pdo->prepare($query);
        $stmt->bindParam(":username", $data->username);
        $stmt->execute();
        
        $user = $stmt->fetch(PDO::FETCH_ASSOC);
        
        
        // ផ្ទៀងផ្ទាត់ពាក្យសម្ងាត់ជាមួយ Hash code ក្នុង Database
        if ($user && password_verify($data->password, $user['password_hash'])) {
            
            // 💡 ថែមត្រង់នេះ៖ វាយត្រូវ -> កត់ត្រាចូល Audit Logs ថាជោគជ័យ (SUCCESS)
            logActivity($user['id'], 'Login', 'success');

           echo json_encode([
    "status" => "success",
    "message" => "ចូលប្រើប្រាស់ជោគជ័យ!",
    "user_id" => $user['id'],
    "redirect" => "dashboard.html" // 👈 ត្រូវប្រាកដថាជាឈ្មោះ file dashboard.html
]);
        } else {
            
            // 💡 ថែមត្រង់នេះ៖ វាយខុស -> កត់ត្រាចូល Audit Logs ថាបរាជ័យ (FAILED)
            logActivity(null, 'Login Failed: Invalid credentials', 'failed');

            echo json_encode(array("status" => "error", "message" => "ឈ្មោះអ្នកប្រើប្រាស់ ឬពាក្យសម្ងាត់មិនត្រឹមត្រូវទេ!"));
        }
    } catch (Exception $e) {
        echo json_encode(array("status" => "error", "message" => "មានបញ្ហាខាងបច្ចេកទេស៖ " . $e->getMessage()));
    }
} else {
    echo json_encode(array("status" => "error", "message" => "សូមបំពេញព័ត៌មានឱ្យបានគ្រប់គ្រាន់!"));
}
?>
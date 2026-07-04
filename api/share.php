<?php
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Headers, Authorization, X-Requested-With");
header("Access-Control-Allow-Methods: POST, OPTIONS");
header("Content-Type: application/json; charset=UTF-8");

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit(0);
}

// ភ្ជាប់ទៅកាន់ Database
$host = "localhost";
$db_name = "secure_share_db";
$username = "root";
$password = "";

try {
    $conn = new PDO("mysql:host=$host;dbname=$db_name", $username, $password);
    $conn->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
} catch(PDOException $e) {
    echo json_encode(["status" => "error", "message" => "មិនអាចភ្ជាប់ទៅ Database បានទេ: " . $e->getMessage()]);
    exit();
}

// ទទួលទិន្នន័យពី Frontend
$data = json_decode(file_get_contents("php://input"), true);

if (
    isset($data['file_id']) && isset($data['shared_by_id']) && 
    isset($data['shared_with_id'])
) {
    
    $file_id = $data['file_id'];
    $shared_by_id = $data['shared_by_id'];     // ID ម្ចាស់ឯកសារ (User 29)
    $shared_with_id = $data['shared_with_id']; // ID អ្នកទទួល (User 30)

    try {
        // ១. ពិនិត្យមើលថាតើ ID អ្នកទទួលមានពិតប្រាកដក្នុងប្រព័ន្ធ និងទាញយក Public Key របស់គាត់
        $checkUser = $conn->prepare("SELECT public_key FROM users WHERE id = :receiver_id");
        $checkUser->bindParam(":receiver_id", $shared_with_id);
        $checkUser->execute();
        $userData = $checkUser->fetch(PDO::FETCH_ASSOC);

        if (!$userData) {
            echo json_encode(["status" => "error", "message" => "រកមិនឃើញ ID អ្នកទទួលនេះនៅក្នុងប្រព័ន្ធឡើយ!"]);
            exit();
        }

        if (empty($userData['public_key'])) {
            echo json_encode(["status" => "error", "message" => "អ្នកទទួលមិនទាន់មាន Public Key នៅក្នុងប្រព័ន្ធដើម្បីចាក់សោឡើយ!"]);
            exit();
        }

        // ២. ទាញយក encrypted_aes_key និង private_key របស់ម្ចាស់ឯកសារ (Sender) ដើម្បីយកមកដោះសោយក AES Key ដើម
        $stmtFile = $conn->prepare("SELECT encrypted_aes_key FROM files WHERE id = :file_id AND uploader_id = :sender_id");
        $stmtFile->execute([':file_id' => $file_id, ':sender_id' => $shared_by_id]);
        $fileData = $stmtFile->fetch(PDO::FETCH_ASSOC);

        $stmtSender = $conn->prepare("SELECT private_key FROM users WHERE id = :sender_id");
        $stmtSender->execute([':sender_id' => $shared_by_id]);
        $senderData = $stmtSender->fetch(PDO::FETCH_ASSOC);

        if (!$fileData || !$senderData) {
            echo json_encode(["status" => "error", "message" => "រកមិនឃើញឯកសារ ឬអ្នកគ្មានសិទ្ធិចែករំលែកឯកសារនេះឡើយ។"]);
            exit();
        }

        // 🔐 ជំហានគ្រីបតូទី ១៖ ដោះសោយក AES Key ដើម ដោយប្រើ Private Key របស់ម្ចាស់ឯកសារ (User 29)
        $ownerEncryptedAesKey = base64_decode($fileData['encrypted_aes_key']);
        $aesPlainKey = "";
        
        $decrypted = openssl_private_decrypt($ownerEncryptedAesKey, $aesPlainKey, $senderData['private_key']);

        if (!$decrypted) {
            echo json_encode(["status" => "error", "message" => "ការដោះសោ RSA របស់ម្ចាស់ឯកសារបរាជ័យ មិនអាចចែករំលែកបានឡើយ។"]);
            exit();
        }

        // 🔐 ជំហានគ្រីបតូទី ២៖ ចាក់សោ AES Key ដើមនោះឡើងវិញ ដោយប្រើ Public Key របស់អ្នកទទួល (User 30)
        $receiverEncryptedKey = "";
        $encrypted = openssl_public_encrypt($aesPlainKey, $receiverEncryptedKey, $userData['public_key']);

        if (!$encrypted) {
            echo json_encode(["status" => "error", "message" => "ការចាក់សោ RSA សម្រាប់អ្នកទទួលបរាជ័យមេកានិច។"]);
            exit();
        }

        // បំប្លែងកូដដែលចាក់សោរួចទៅជា Base64 ដើម្បីរក្សាទុកក្នុង Database ឱ្យមានសុវត្ថិភាព
        $encrypted_key_for_receiver = base64_encode($receiverEncryptedKey);

        // ៣. ពិនិត្យមើលការពារកុំឱ្យ Share ជាន់គ្នា
        $stmtCheckShare = $conn->prepare("SELECT id FROM file_shares WHERE file_id = :file_id AND shared_with_id = :shared_with_id");
        $stmtCheckShare->execute([':file_id' => $file_id, ':shared_with_id' => $shared_with_id]);
        if ($stmtCheckShare->rowCount() > 0) {
            echo json_encode(["status" => "error", "message" => "ឯកសារនេះត្រូវបានចែករំលែកទៅកាន់ User នេះរួចរាល់ហើយ។"]);
            exit();
        }

        // ៤. បញ្ចូលទិន្នន័យទៅក្នុង Table file_shares
        $query = "INSERT INTO file_shares (file_id, shared_by_id, shared_with_id, encrypted_key_for_receiver, shared_at) 
                  VALUES (:file_id, :shared_by_id, :shared_with_id, :encrypted_key_for_receiver, NOW())";
        
        $stmt = $conn->prepare($query);
        $stmt->bindParam(":file_id", $file_id);
        $stmt->bindParam(":shared_by_id", $shared_by_id);
        $stmt->bindParam(":shared_with_id", $shared_with_id);
        $stmt->bindParam(":encrypted_key_for_receiver", $encrypted_key_for_receiver);

        if ($stmt->execute()) {
            echo json_encode(["status" => "success", "message" => "បានចែករំលែក File និងចាក់សោ RSA ឱ្យអ្នកទទួលជោគជ័យ!"]);
        } else {
            echo json_encode(["status" => "error", "message" => "មានបញ្ហាក្នុងការរក្សាទុកទិន្នន័យនៃការចែករំលែក!"]);
        }
    } catch (PDOException $e) {
        echo json_encode(["status" => "error", "message" => "Error Database: " . $e->getMessage()]);
    }
} else {
    echo json_encode(["status" => "error", "message" => "ទិន្នន័យមិនគ្រប់គ្រាន់ឡើយ!"]);
}
?>
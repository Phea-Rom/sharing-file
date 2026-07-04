<?php
header("Access-Control-Allow-Origin: *");
header("Access-Control-Allow-Headers: Content-Type");
header("Access-Control-Allow-Methods: POST, GET, OPTIONS");
header("Content-Type: application/json; charset=UTF-8");

// បើកការបង្ហាញ Error ដើម្បីការពារការគាំងងងឹត
ini_set('display_errors', 0); // ដាក់ 0 ដើម្បីកុំឱ្យខូចទម្រង់ JSON ពេលតេស្ត Ajax
error_reporting(E_ALL);

require_once "../config/db.php"; // ពិនិត្យមើលផ្លូវទៅកាន់ db.php ឱ្យត្រូវ
date_default_timezone_set('Asia/Phnom_Penh');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    exit(0);
}

// ===================================================
// 📥 ដំណាក់កាលទី ១៖ ទទួល POST ពី JavaScript ដើម្បីបង្កើត Token
// ===================================================
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // ចាប់យកទិន្នន័យ JSON Payload ដែលបាញ់មកពី Fetch
    $inputData = json_decode(file_get_contents("php://input"), true);

    if (isset($inputData['file_id']) && isset($inputData['user_id'])) {
        $file_id = intval($inputData['file_id']);
        $user_id = intval($inputData['user_id']);

        try {
            // ១. ពិនិត្យមើលឯកសារក្នុង Database
            $stmtFile = $pdo->prepare("SELECT * FROM files WHERE id = :file_id");
            $stmtFile->execute([':file_id' => $file_id]);
            $fileData = $stmtFile->fetch(PDO::FETCH_ASSOC);

            if (!$fileData) {
                echo json_encode(array("status" => "error", "message" => "រកមិនឃើញឯកសារលេខ ID: $file_id នេះទេ"));
                exit();
            }

            // ២. ពិនិត្យសិទ្ធិ (បើជាម្ចាស់ uploader_id ស្មើ user_id ឬមានការ Share ឱ្យក្នុងតារាង file_shares)
            if ($fileData['uploader_id'] != $user_id) {
                $stmtShare = $pdo->prepare("SELECT id FROM file_shares WHERE file_id = :file_id AND shared_with_id = :user_id");
                $stmtShare->execute([':file_id' => $file_id, ':user_id' => $user_id]);
                if (!$stmtShare->fetch()) {
                    echo json_encode(array("status" => "error", "message" => "អ្នកគ្មានសិទ្ធិទាញយកឯកសារនេះឡើយ (មិនមែនជាម្ចាស់ ឬមិនទាន់បានចែករំលែក)។"));
                    exit();
                }
            }

            // ៣. បង្កើត Token រក្សាទុកក្នុងតារាង download_tokens
            $token = bin2hex(random_bytes(16)); 
            $current_time = date('Y-m-d H:i:s');
            $expires_at = date('Y-m-d H:i:s', strtotime('+5 minutes')); // រក្សាទុកបាន ៥ នាទី

            $stmtInsert = $pdo->prepare("INSERT INTO download_tokens (file_id, user_id, token, is_used, expires_at, created_at) 
                                         VALUES (:file_id, :user_id, :token, 0, :expires_at, :created_at)");
            $stmtInsert->execute([
                ':file_id'    => $file_id,
                ':user_id'    => $user_id,
                ':token'      => $token,
                ':expires_at' => $expires_at,
                ':created_at' => $current_time
            ]);

            // ឆ្លើយតបទៅកាន់ JavaScript វិញជាទម្រង់ JSON ត្រឹមត្រូវ
            echo json_encode(array(
                "status"  => "success", 
                "message" => "បង្កើត Token ជោគជ័យ!", 
                "token"   => $token
            ));
            exit();

        } catch (PDOException $e) {
            echo json_encode(array("status" => "error", "message" => "Database Error: " . $e->getMessage()));
            exit();
        }
    } else {
        echo json_encode(array("status" => "error", "message" => "ទិន្នន័យផ្ញើមកមិនគ្រប់គ្រាន់ឡើយ។"));
        exit();
    }
}

// ===================================================
// 📤 ដំណាក់កាលទី ២៖ ទទួល GET ពីលីង Browser ដើម្បីបង្ខំទាញយក File
// ===================================================
if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    
    $file_id = null;
    $user_id = null;
    $token_id_to_update = null;

    // ករណីទី១៖ ដោនឡូតតាមរយៈ Token (សុវត្ថិភាពខ្ពស់)
    if (isset($_GET['token'])) {
        $token = $_GET['token'];
        try {
            $current_php_time = date('Y-m-d H:i:s');
            $stmtToken = $pdo->prepare("SELECT * FROM download_tokens WHERE token = :token AND is_used = 0 AND expires_at > :current_time");
            $stmtToken->execute([
                ':token'        => $token,
                ':current_time' => $current_php_time
            ]);
            $tokenData = $stmtToken->fetch(PDO::FETCH_ASSOC);

            if (!$tokenData) {
                header("Content-Type: text/html; charset=UTF-8");
                echo "<h3 style='color:red; text-align:center; margin-top:50px;'>❌ លីងទាញយកនេះមិនត្រឹមត្រូវ ហួសកំណត់ ឬត្រូវបានប្រើប្រាស់រួចហើយ!</h3>";
                exit();
            }
            $file_id = $tokenData['file_id'];
            $user_id = $tokenData['user_id'];
            $token_id_to_update = $tokenData['id'];
        } catch (PDOException $e) {
            die("Error Token: " . $e->getMessage());
        }
    } 
    // ករណីទី២៖ ដោនឡូតផ្ទាល់តាមលីង URL (សម្រាប់ទប់ទល់លីងតេស្តរបស់អ្នក)
    elseif (isset($_GET['file_id']) && isset($_GET['user_id'])) {
        $file_id = intval($_GET['file_id']);
        $user_id = intval($_GET['user_id']);
    } 
    else {
        header("Content-Type: application/json; charset=UTF-8");
        echo json_encode(array("status" => "error", "message" => "សំណើរសុំមិនត្រឹមត្រូវ (Invalid Request)។"));
        exit();
    }

    // --- ដំណើរការទាញយក និង Decrypt ឯកសារពិតប្រាកដ ---
    try {
        $stmtFile = $pdo->prepare("SELECT * FROM files WHERE id = :file_id");
        $stmtFile->execute([':file_id' => $file_id]);
        $fileData = $stmtFile->fetch(PDO::FETCH_ASSOC);

        if (!$fileData) {
            die("រកមិនឃើញឯកសារនៅក្នុងប្រព័ន្ធឡើយ។");
        }

        $stmtUser = $pdo->prepare("SELECT private_key FROM users WHERE id = :user_id");
        $stmtUser->execute([':user_id' => $user_id]);
        $userData = $stmtUser->fetch(PDO::FETCH_ASSOC);

        if (!$userData || empty($userData['private_key'])) {
            die("រកមិនឃើញគណនី ឬ Private Key ឡើយ។");
        }

        // ទាញយកកូនសោសម្ងាត់ AES Key
        if ($fileData['uploader_id'] == $user_id) {
            // បើជាម្ចាស់ផ្ទាល់ គឺសោសម្ងាត់អាចនៅក្នុងតារាង files (អាស្រ័យលើរចនាសម្ព័ន្ធរបស់អ្នក)
            $aesKeyBase64 = isset($fileData['encrypted_key']) ? $fileData['encrypted_key'] : ''; 
        } else {
            $stmtShare = $pdo->prepare("SELECT encrypted_key_for_receiver FROM file_shares WHERE file_id = :file_id AND shared_with_id = :user_id");
            $stmtShare->execute([':file_id' => $file_id, ':user_id' => $user_id]);
            $shareData = $stmtShare->fetch(PDO::FETCH_ASSOC);
            if (!$shareData) {
                die("អ្នកគ្មានសិទ្ធិទទួលបានឯកសារនេះឡើយ។");
            }
            $aesKeyBase64 = $shareData['encrypted_key_for_receiver'];
        }

        // រៀបចំបកស្រាយកូដសម្ងាត់ (RSA Decryption)
        $encryptedAesKey = base64_decode($aesKeyBase64);
        $aesKey = "";
        $decrypted = openssl_private_decrypt($encryptedAesKey, $aesKey, $userData['private_key']);

        if (!$decrypted) {
            die("ការដោះសោ RSA បរាជ័យ! Private Key មិនត្រូវគ្នាជាមួយកូនសោឯកសារឡើយ។");
        }

        // អានទិន្នន័យឯកសារដែលបាន Encrypt រួចធ្វើការ Decrypt (AES-256-CBC)
        $filePath = $fileData['file_path'];
        if (!file_exists($filePath)) {
            die("ឯកសារដើមពុំមាននៅលើ Server ឡើយ។");
        }

        $encryptedFileData = file_get_contents($filePath);
        $rawBuffer = base64_decode($encryptedFileData);

        $ivLength = openssl_cipher_iv_length('aes-256-cbc');
        $iv = substr($rawBuffer, 0, $ivLength);
        $encryptedContent = substr($rawBuffer, $ivLength);

        $decryptedFileContent = openssl_decrypt($encryptedContent, 'aes-256-cbc', $aesKey, 0, $iv);

        if ($decryptedFileContent === false) {
            die("ការបំប្លែងឯកសារ (AES Decryption) បរាជ័យ។");
        }

        // បើប្រើ Token ត្រូវកំណត់ថាប្រើប្រាស់រួច (is_used = 1) ដើម្បីការពារការដោនឡូតត្រួតពិនិត្យម្តងទៀត
        if ($token_id_to_update !== null) {
            $stmtUpdateToken = $pdo->prepare("UPDATE download_tokens SET is_used = 1 WHERE id = :id");
            $stmtUpdateToken->execute([':id' => $token_id_to_update]);
        }

        // បង្ខំ Browser ឱ្យទាញយក (Force Download File)
        if (ob_get_level()) { ob_end_clean(); }
        
        header('Content-Description: File Transfer');
        header('Content-Type: application/octet-stream');
        header('Content-Disposition: attachment; filename="' . basename($fileData['file_name']) . '"');
        header('Expires: 0');
        header('Cache-Control: must-revalidate');
        header('Pragma: public');
        header('Content-Length: ' . strlen($decryptedFileContent));
        
        echo $decryptedFileContent;
        exit();

    } catch (PDOException $e) {
        die("Error Database: " . $e->getMessage());
    }
}
?>
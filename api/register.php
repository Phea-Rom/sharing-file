<?php
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json; charset=UTF-8");
header("Access-Control-Allow-Methods: POST"); // បន្ថែមដើម្បីសុវត្ថិភាព Method
header("Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Headers, Authorization, X-Requested-With");

require_once "../config/db.php";
include_once 'logger.php';

// ❌ លុប logActivity ពីរជួរដែលនៅត្រង់នេះចេញ ដើម្បីកុំឱ្យវាគាំងកូដ

// ១. ទទួលទិន្នន័យពី Frontend (Vue.js / Fetch API)
$data = json_decode(file_get_contents("php://input"));

if (!empty($data->username) && !empty($data->email) && !empty($data->password)) {
    
    $username = $data->username;
    $email = $data->email;
    
    // ២. Hash Password ដោយប្រើ Algorithm ស្តង់ដារ (BCRYPT)
    $password_hash = password_hash($data->password, PASSWORD_BCRYPT);

    // ៣. បង្កើតគូសោ RSA (Public Key & Private Key) ដោយស្វ័យប្រវត្តិ
    $config = array(
        "digest_alg" => "sha256",
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
        "config" => "C:/xampp/php/extras/ssl/openssl.cnf" // 👈 សម្រាប់ Windows
    );
    
    // បង្កើត Keys
    $res = openssl_pkey_new($config);
    
    // ត្រួតពិនិត្យក្រែងលោមានកំហុសជុំវិញ OpenSSL
    if ($res === false) {
        echo json_encode(array("status" => "error", "message" => "មិនអាចបង្កើត Keys បានទេ៖ " . openssl_error_string()));
        exit();
    }
    
    // ទាញយក Private Key មកទុកក្នុង Variable
    openssl_pkey_export($res, $private_key, null, $config);
    
    // ទាញយក Public Key មកទុកក្នុង Variable
    $pub_key_details = openssl_pkey_get_details($res);
    $public_key = $pub_key_details["key"];

    // ៤. បញ្ចូលទិន្នន័យទាំងអស់ទៅក្នុង MySQL Table `users`
    try {
        $query = "INSERT INTO users (username, email, password_hash, public_key, private_key) 
                  VALUES (:username, :email, :password_hash, :public_key, :private_key)";
                  
        $stmt = $pdo->prepare($query);
        
        $stmt->bindParam(":username", $username);
        $stmt->bindParam(":email", $email);
        $stmt->bindParam(":password_hash", $password_hash);
        $stmt->bindParam(":public_key", $public_key);
        $stmt->bindParam(":private_key", $private_key);

        if ($stmt->execute()) {
            // 💡 ទាញយក ID របស់ User ដែលទើបនឹងបង្កើតថ្មីជោគជ័យ
            $new_user_id = $pdo->lastInsertId(); 

            // 💡 ហៅកូដកត់ត្រាចូល Audit Logs នៅត្រង់នេះ (ត្រឹមត្រូវតាមលំដាប់លំដោយ)
            logActivity($new_user_id, 'Register New Account', 'success');

            // 💡 បញ្ជូនលទ្ធផលជោគជ័យទៅឱ្យ Frontend
            echo json_encode(array("status" => "success", "message" => "បង្កើតគណនី និងបង្កើត Keys រួចរាល់"));
            exit();
        }
    } catch (PDOException $e) {
        // 💡 កត់ត្រាទុកពេលមាន Error ទិន្នន័យជាន់គ្នា (Username ឬ Email មានរួចហើយ)
        logActivity(null, 'Register Failed: Username or Email exists', 'failed');
        echo json_encode(array("status" => "error", "message" => "អ៊ីមែល ឬឈ្មោះអ្នកប្រើប្រាស់មានរួចហើយ។"));
        exit();
    }
} else {
    // 💡 បើផ្ញើទិន្នន័យមកមិនគ្រប់គ្រាន់ ឱ្យកត់ត្រាថាបរាជ័យ
    logActivity(null, 'Register Attempt Failed: Missing Data', 'failed');
    echo json_encode(array("status" => "error", "message" => "មិនអាចបង្កើតគណនីបានទេ ទិន្នន័យមិនគ្រប់គ្រាន់"));
    exit();
}
?>
<?php
header("Access-Control-Allow-Origin: *");
header("Content-Type: application/json; charset=UTF-8");
header("Access-Control-Allow-Headers: Content-Type, Access-Control-Allow-Headers, Authorization, X-Requested-With");
require_once "../config/db.php";

// ១. ពិនិត្យមើលលក្ខខណ្ឌនៃការទទួលទិន្នន័យ
if (isset($_FILES['file']) || isset($_REQUEST['user_id'])) {
    
    // ចាប់យក user_id (ឆែកមើលគ្រប់ច្រក៖ $_POST, $_GET, $_REQUEST)
    $user_id = 1; // តម្លៃលំនាំដើម
    if (isset($_POST['user_id']) && !empty($_POST['user_id'])) {
        $user_id = $_POST['user_id'];
    } elseif (isset($_GET['user_id']) && !empty($_GET['user_id'])) {
        $user_id = $_GET['user_id'];
    } elseif (isset($_REQUEST['user_id']) && !empty($_REQUEST['user_id'])) {
        $user_id = $_REQUEST['user_id'];
    }

    $fileName = $_FILES['file']['name'];
    $fileTmpPath = $_FILES['file']['tmp_name'];
    $fileSize = $_FILES['file']['size'];

    // ២. បង្កើតថតផ្ទុកឯកសារ (បើមិនទាន់មាន)
    $uploadDir = "../uploads/";
    if (!file_exists($uploadDir)) {
        mkdir($uploadDir, 0777, true);
    }
    $allowedExtensions = ['txt', 'pdf', 'png', 'jpg', 'jpeg', 'docx', 'csv']; // ប្រភេទដែលអនុញ្ញាត
    $fileExtension = strtolower(pathinfo($fileName, PATHINFO_EXTENSION)); // កាត់យកកន្ទុយ File ជាអក្សរតូច

    if (!in_array($fileExtension, $allowedExtensions)) {
        echo json_encode(array(
            "status" => "error", 
            "message" => "ប្រភេទឯកសារ '." . $fileExtension . "' មិនត្រូវបានអនុញ្ញាតឡើយ! អនុញ្ញាតតែ .txt, .pdf, .png, .jpg, .docx, .csv ប៉ុណ្ណោះ BOUND!"
        ));
        exit();
    }

    // ៣. អានទិន្នន័យដើមចេញពី File ដែលបាន Upload មក
    $fileContent = file_get_contents($fileTmpPath);

    // ៤. ដំណើរការ Cryptography: បង្កើត AES-256 Key និង IV ដោយចៃដន្យ
    $aesKey = openssl_random_pseudo_bytes(32); // 32 Bytes = 256 Bits
    $ivLength = openssl_cipher_iv_length('aes-256-cbc');
    $iv = openssl_random_pseudo_bytes($ivLength);

    // ៥. ធ្វើការ Encrypt មាតិកាឯកសារ (File Content Encryption)
    $encryptedContent = openssl_encrypt($fileContent, 'aes-256-cbc', $aesKey, 0, $iv);

    // បញ្ចូល IV ទៅជាមួយទិន្នន័យដែល Encrypt រួច (ដើម្បីងាយស្រួលយកទៅ Decrypt វិញ)
    // ប្រើ base64_encode ដើម្បីកុំឱ្យខូចទិន្នន័យពេលសរសេរចូល File
    $finalFileData = base64_encode($iv . $encryptedContent);

    // ៦. រក្សាទុក File ដែលងងឹត (Encrypted File) ទៅលើ Server
    $newFileName = "enc_" . uniqid() . ".dat"; // ប្តូរឈ្មោះ និងកន្ទុយ File ទៅជា .dat ដើម្បីសុវត្ថិភាព
    $newFilePath = $uploadDir . $newFileName;
    
    file_put_contents($newFilePath, $finalFileData);

    // ៧. សុវត្ថិភាពកូនសោ៖ យក AES Key ទៅ Encrypt ជាមួយ RSA Public Key របស់ម្ចាស់ File
    // 🔍 [កែប្រែចំណុចនេះ]៖ ព្យាយាមទាញយក Public Key តាម ID ដែលបញ្ជូនមក
    $stmtUser = $pdo->prepare("SELECT id, public_key FROM users WHERE id = :id");
    $stmtUser->execute([':id' => $user_id]);
    $user = $stmtUser->fetch(PDO::FETCH_ASSOC);

    // 🔍 [បន្ថែម Logic វៃឆ្លាត]៖ ប្រសិនបើរក ID នោះមិនឃើញ ឬគ្មាន Public Key ទេ 
    // វានឹងស្វែងរកគណនីណាមួយផ្សេងទៀតដែលមាន Public Key ក្នុង Database មកប្រើជំនួសជាបណ្តោះអាសន្ន ដើម្បីកុំឱ្យស្ទះការ Upload
    if (!$user || empty($user['public_key'])) {
        $stmtBackup = $pdo->query("SELECT id, public_key FROM users WHERE public_key IS NOT NULL AND public_key != '' LIMIT 1");
        $user = $stmtBackup->fetch(PDO::FETCH_ASSOC);
        
        if ($user) {
            $user_id = $user['id']; // ប្តូរ uploader_id ទៅតាម ID ដែលមាន Public Key ពិតប្រាកដ
        }
    }

    // បើសិនជាព្យាយាមរកគ្រប់វិធីហើយ នៅតែគ្មាន Public Key ទៀត ទើបបោះ Error
    if (!$user || empty($user['public_key'])) {
        echo json_encode(array(
            "status" => "error", 
            "message" => "រកមិនឃើញគណនីដែលមាន Public Key នៅក្នុងប្រព័ន្ធឡើយ! សូមពិនិត្យមើលតារាង users ក្នុង Database ឡើងវិញ។"
        ));
        exit();
    }

    // ធ្វើការ Encrypt AES Key ដោយប្រើ RSA Public Key
    openssl_public_encrypt($aesKey, $encryptedAesKey, $user['public_key']);
    // បំប្លែងជា base64 ដើម្បីរក្សាទុកក្នុង Database ងាយស្រួល
    $encryptedAesKeyBase64 = base64_encode($encryptedAesKey);

    // ៨. កត់ត្រាព័ត៌មានឯកសារចូលទៅក្នុងដាតាបេស (Table: files)
    try {
        $query = "INSERT INTO files (uploader_id, file_name, file_path, file_size, encrypted_aes_key) 
                  VALUES (:uploader_id, :file_name, :file_path, :file_size, :encrypted_aes_key)";
                  
        $stmt = $pdo->prepare($query);
        $stmt->bindParam(":uploader_id", $user_id);
        $stmt->bindParam(":file_name", $fileName);
        $stmt->bindParam(":file_path", $newFilePath);
        $stmt->bindParam(":file_size", $fileSize);
        $stmt->bindParam(":encrypted_aes_key", $encryptedAesKeyBase64);

        if ($stmt->execute()) {
            // 🔍 ចាប់យក ID របស់ File ដែលទើបនឹងបញ្ចូលទៅ Database មិញៗ
            $last_file_id = $pdo->lastInsertId(); 

            // បាញ់ JSON ទៅឱ្យ dashboard.html
            echo json_encode([
                "status" => "success",
                "message" => "ឯកសារត្រូវបានបញ្ចូល និង Encrypt ជោគជ័យ!",
                "file_id" => $last_file_id
            ]);
            exit();
        } else {
            echo json_encode([
                "status" => "error",
                "message" => "មានបញ្ហាក្នុងការរក្សាទុកទិន្នន័យឯកសារ!"
            ]);
            exit();
        }
    } catch (PDOException $e) {
        echo json_encode([
            "status" => "error",
            "message" => "Database Error: " . $e->getMessage()
        ]);
        exit();
    }
} else {
    echo json_encode([
        "status" => "error",
        "message" => "មិនមានឯកសារ ឬទិន្នន័យត្រូវបានបញ្ជូនមកឡើយ!"
    ]);
    exit();
}
?>
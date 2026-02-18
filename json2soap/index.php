<?php

// --- 1. Security & Auth ---
$config = json_decode(file_get_contents('config.json'), true);
$apiSecret = "YOUR_INTERNAL_SECRET_TOKEN"; 

$headers = getallheaders();
$authHeader = $headers['Authorization'] ?? '';

if ($authHeader !== "Bearer $apiSecret") {
    sendResponse(401, ["error" => "Unauthorized"]);
}

// --- 2. Route Matching ---
$routeKey = $_SERVER['REQUEST_METHOD'] . " " . $_SERVER['REQUEST_URI'];
$route = $config['endpoints'][$routeKey] ?? null;

if (!$route) {
    sendResponse(404, ["error" => "Endpoint not mapped"]);
}

// --- 3. Payload & WS-Security Logic ---
$input = json_decode(file_get_contents('php://input'), true) ?? [];
$templatePath = "templates/" . $route['template'];

if (!file_exists($templatePath)) {
    sendResponse(500, ["error" => "Template missing"]);
}

$xmlPayload = file_get_contents($templatePath);

// Generate WS-Security Header if enabled
//$wsseXml = "";
//if (isset($route['ws_security']) && $route['ws_security']['enabled']) {
//    $wsseXml = generateWsseHeader($route['ws_security']['username'], $route['ws_security']['password']);
//}
//$xmlPayload = str_replace("{{WSSE_HEADER}}", $wsseXml, $xmlPayload);

// Inside index.php logic
$wsseXml = "";
if (isset($route['ws_security']) && $route['ws_security']['enabled']) {
    $wsseXml = generateWsseHeader($route['ws_security']);
}
$xmlPayload = str_replace("{{WSSE_HEADER}}", $wsseXml, $xmlPayload);

// Replace standard JSON body variables
foreach ($input as $key => $value) {
    $xmlPayload = str_replace("{{{$key}}}", htmlspecialchars($value), $xmlPayload);
}

// --- 4. Execute SOAP Call ---
$ch = curl_init($route['soap_url']);
curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
curl_setopt($ch, CURLOPT_POST, true);
curl_setopt($ch, CURLOPT_POSTFIELDS, $xmlPayload);
curl_setopt($ch, CURLOPT_HTTPHEADER, [
    'Content-Type: text/xml; charset=utf-8',
    'SOAPAction: ' . $route['soap_action']
]);

$response = curl_exec($ch);
$httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
curl_close($ch);

// --- 5. Transform & Send Response ---
$jsonResponse = soapToJson($response);

if ($httpCode >= 400 || isset($jsonResponse['Body']['Fault'])) {
    sendResponse($httpCode >= 400 ? $httpCode : 500, [
        "status" => "failure",
        "error" => $jsonResponse['Body']['Fault'] ?? "SOAP Error"
    ]);
}

sendResponse(200, ["status" => "success", "data" => $jsonResponse['Body'] ?? $jsonResponse]);

// --- HELPER FUNCTIONS ---

function sendResponse($code, $data) {
    header('Content-Type: application/json');
    http_response_code($code);
    echo json_encode($data);
    exit;
}

function generateWsseHeader($wsConfig) {
    $user = htmlspecialchars($wsConfig['username']);
    $pass = $wsConfig['password']; // Don't escape yet, we need raw string for Digest
    $useTimestamp = $wsConfig['use_timestamp'] ?? false;
    $useNonce = $wsConfig['use_nonce'] ?? false;
    $type = $wsConfig['type'] ?? 'PasswordText';

    $created = gmdate('Y-m-d\TH:i:s\Z');
    $nonce = $useNonce ? bin2hex(random_bytes(16)) : null;
    
    // Logic for PasswordDigest vs PasswordText
    if ($type === 'PasswordDigest') {
        $passwordType = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest';
        // Digest = B64( SHA1( Nonce + Created + Password ) )
        // Nonce must be the raw binary, not the hex string, for the hash
        $rawNonce = $useNonce ? pack('H*', $nonce) : '';
        $passwordValue = base64_encode(sha1($rawNonce . $created . $pass, true));
    } else {
        $passwordType = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText';
        $passwordValue = htmlspecialchars($pass);
    }

    // Build the XML
    $xml = '<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd">';
    
    if ($useTimestamp) {
        $xml .= '<wsu:Timestamp wsu:Id="TS-1">
                    <wsu:Created>'.$created.'</wsu:Created>
                    <wsu:Expires>'.gmdate('Y-m-d\TH:i:s\Z', time() + 300).'</wsu:Expires>
                 </wsu:Timestamp>';
    }

    $xml .= '<wsse:UsernameToken wsu:Id="UserToken-1">
                <wsse:Username>'.$user.'</wsse:Username>
                <wsse:Password Type="'.$passwordType.'">'.$passwordValue.'</wsse:Password>';
    
    if ($useNonce) {
        $xml .= '<wsse:Nonce EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary">'.base64_encode($nonce).'</wsse:Nonce>';
    }

    if ($useTimestamp) {
        $xml .= '<wsu:Created>'.$created.'</wsu:Created>';
    }

    $xml .= '</wsse:UsernameToken></wsse:Security>';
    
    return $xml;
}

function soapToJson($xmlString) {
    if (!$xmlString) return [];
    // Strip namespaces for easier JSON access
    $cleanXml = preg_replace("/(<\/?)(\w+):([^>]*>)/", "$1$3", $xmlString);
    $xmlObject = simplexml_load_string($cleanXml);
    return $xmlObject ? json_decode(json_encode($xmlObject), true) : ["error" => "Invalid XML"];
}

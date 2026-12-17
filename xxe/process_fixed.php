<?php
// FIXED version — XXE mitigation (CWE-611)
// 1) Do NOT enable entity substitution (remove LIBXML_NOENT)
// 2) Do NOT load external DTDs (remove LIBXML_DTDLOAD)
// 3) Block network fetches (LIBXML_NONET)
// 4) Disable the legacy entity loader (PHP < 8.0)
// 5) Hide internal errors and encode output

ini_set('display_errors', 0);
ini_set('display_startup_errors', 0);
error_reporting(0);

$xmlfile = file_get_contents('php://input');

// Basic size guard
if ($xmlfile === false || strlen($xmlfile) > 65536) {
    http_response_code(413);
    die("Payload too large");
}

if (function_exists('libxml_disable_entity_loader')) {
    libxml_disable_entity_loader(true); // PHP < 8.0 only
}

$dom = new DOMDocument();

// LIBXML_NONET prevents network access; the dangerous flags are gone.
if (!$dom->loadXML($xmlfile, LIBXML_NONET)) {
    http_response_code(400);
    die("Invalid XML");
}

$data = simplexml_import_dom($dom);
$message = (string)($data->message ?? '');

// Encode the output to also prevent reflected XSS
echo "Your message has been delivered: " . htmlspecialchars($message, ENT_QUOTES, 'UTF-8');
?>

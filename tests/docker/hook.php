<?php
// Test webhook receiver: php -S 0.0.0.0:9099 hook.php. Appends each POST to /tmp/hooks.jsonl.
// A path containing "fail" answers 500, to test retries.
$body = file_get_contents('php://input');
$headers = function_exists('getallheaders') ? getallheaders() : [];
file_put_contents('/tmp/hooks.jsonl', json_encode(['path' => $_SERVER['REQUEST_URI'], 'headers' => $headers, 'body' => $body]) . "\n", FILE_APPEND | LOCK_EX);
http_response_code(str_contains($_SERVER['REQUEST_URI'], 'fail') ? 500 : 200);

<?php
return [
    'data_dir' => '/data',
    'region' => 'us-east-1',
    'min_part_size' => 5 * 1024 * 1024,
    'cors_origins' => [],
    'debug_signatures' => true,
    'ssec_allow_http' => true,
    'metrics_token' => 'test-metrics-token',
    'audit_log' => '/data/audit.log',
    'notify_after_request' => false,
    'complete_keepalive_seconds' => 1, // review_test.php slows a part down to see the keepalive
    'metrics_cache_seconds' => 5, // short, so round3_test sees its new bucket; review_test checks the cache
];

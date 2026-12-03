<?php
declare(strict_types=1);

// As on cPanel: this file sits in public_html/s3 and the app lives outside public_html.
require '/app/src/bootstrap.php';

S3Store\App::run();

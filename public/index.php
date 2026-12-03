<?php
declare(strict_types=1);

// Point this at the folder that holds src/ and config.php if you move things.
require __DIR__ . '/../src/bootstrap.php';

S3Store\App::run();

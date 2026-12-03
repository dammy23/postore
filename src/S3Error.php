<?php
declare(strict_types=1);

namespace S3Store;

/** An error that is returned to the client as an S3 XML error document. */
final class S3Error extends \RuntimeException
{
    private const STATUS = [
        'AccessDenied' => 403,
        'AuthorizationHeaderMalformed' => 400,
        'BadDigest' => 400,
        'BucketAlreadyOwnedByYou' => 409,
        'BucketNotEmpty' => 409,
        'EntityTooLarge' => 400,
        'EntityTooSmall' => 400,
        'IncompleteBody' => 400,
        'InternalError' => 500,
        'InvalidAccessKeyId' => 403,
        'InvalidArgument' => 400,
        'InvalidBucketState' => 409,
        'InvalidEncryptionAlgorithmError' => 400,
        'InvalidRetentionPeriod' => 400,
        'NoSuchObjectLockConfiguration' => 404,
        'NoSuchVersion' => 404,
        'ObjectLocked' => 403,
        'OperationAborted' => 409,
        'SlowDown' => 503,
        'InvalidBucketName' => 400,
        'InvalidDigest' => 400,
        'InvalidPart' => 400,
        'InvalidPartOrder' => 400,
        'InvalidRange' => 416,
        'InvalidRequest' => 400,
        'KeyTooLongError' => 400,
        'MalformedPolicy' => 400,
        'MalformedXML' => 400,
        'MethodNotAllowed' => 405,
        'MissingContentLength' => 411,
        'MissingSecurityHeader' => 400,
        'NoSuchBucket' => 404,
        'NoSuchBucketPolicy' => 404,
        'NoSuchCORSConfiguration' => 404,
        'NoSuchKey' => 404,
        'NoSuchLifecycleConfiguration' => 404,
        'NoSuchTagSet' => 404,
        'NoSuchUpload' => 404,
        'NoSuchWebsiteConfiguration' => 404,
        'NotImplemented' => 501,
        'ObjectLockConfigurationNotFoundError' => 404,
        'PreconditionFailed' => 412,
        'ReplicationConfigurationNotFoundError' => 404,
        'RequestTimeTooSkewed' => 403,
        'ServerSideEncryptionConfigurationNotFoundError' => 404,
        'SignatureDoesNotMatch' => 403,
        'XAmzContentSHA256Mismatch' => 400,
    ];

    public readonly string $s3Code;
    public readonly int $status;
    public array $headers = [];

    public function __construct(string $code, string $message = '', ?int $status = null)
    {
        parent::__construct($message !== '' ? $message : $code);
        $this->s3Code = $code;
        $this->status = $status ?? (self::STATUS[$code] ?? 400);
    }
}

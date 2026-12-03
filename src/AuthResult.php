<?php
declare(strict_types=1);

namespace S3Store;

/** A verified signature: who signed, and what chunk signatures must chain from. */
final class AuthResult
{
    public function __construct(
        public readonly array $key,
        public readonly string $payloadHash,
        public readonly string $seedSignature,
        public readonly string $signingKey,
        public readonly string $amzDate,
        public readonly string $scope,
    ) {
    }

    public function accessKey(): string
    {
        return $this->key['access_key'];
    }

    public function isAdmin(): bool
    {
        return (int) $this->key['is_admin'] === 1;
    }

    public function readonly(): bool
    {
        return (int) $this->key['readonly'] === 1;
    }

    public function allBuckets(): bool
    {
        return trim($this->key['buckets']) === '*';
    }

    public function canSeeBucket(string $bucket): bool
    {
        if ($this->isAdmin() || $this->allBuckets()) {
            return true;
        }
        $list = array_map('trim', explode(',', $this->key['buckets']));
        return in_array($bucket, $list, true);
    }
}

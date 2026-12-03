<?php
declare(strict_types=1);

namespace S3Store;

/** Receives the running hash of a blob as it is written. */
final class BlobHash
{
    private \HashContext $ctx;
    public string $value = '';

    public function __construct()
    {
        $this->ctx = hash_init(HashFilter::ALGO);
    }

    public function update(string $data): void
    {
        hash_update($this->ctx, $data);
    }

    public function finish(): void
    {
        if ($this->value === '') {
            $this->value = HashFilter::ALGO . ':' . hash_final($this->ctx);
        }
    }
}

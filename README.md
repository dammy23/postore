# PHP S3 Store

A small S3-compatible object store written in plain PHP, with a web console, in the spirit of MinIO.
It runs as ordinary web requests, so it works on shared cPanel hosting with no daemon and no extra port.

## What works

- **S3 API with Signature V4:** header-signed and presigned requests, plus signed and unsigned `aws-chunked` streaming uploads with trailing checksums.
- **Buckets:** create, delete, head and location. Also a simple public-access setting for a whole bucket (download, or download and list), readable and writable as a bucket policy or ACL.
- **Objects:** put, get with ranges and conditional headers, head, delete, multi-delete, copy, ACLs and user metadata.
- **Listing:** ListObjects V1 and V2 with prefix, delimiter and paging, and ListObjectVersions with key and version-id paging.
- **Multipart uploads:** create, upload part, upload part copy, complete, abort, list parts and list uploads.
- **Versioning:** enable or suspend per bucket. Overwrites and deletes keep older versions, deletes leave delete markers, and any version can be read, copied, restored or permanently deleted by version id.
- **Object lock:** buckets created with object lock, GOVERNANCE and COMPLIANCE retention (per object or as a bucket default), and legal hold.
- **Lifecycle rules:** expire current objects after a number of days or on a date, remove older versions after a number of days (optionally keeping the newest few), remove leftover delete markers, and abort unfinished uploads. Rules can filter by prefix, object size and tags.
- **Tags:** object tags (per version, set on upload, copy, multipart or later) and bucket tags.
- **Server-side encryption:** SSE-S3 (`AES256`), per request or as a bucket default, and SSE-C (keys you send with each request, never stored). Master keys can be rotated.
- **Key policies:** IAM-style JSON policies on access keys (actions, resources, key prefixes, IP ranges, tags, `${aws:username}`; Deny wins).
- **Event notifications** to webhooks, in the S3 event format, signed with HMAC.
- **Bitrot detection:** every stored file has an xxh128 checksum; `scrub` re-reads them and reports damage.
- **Monitoring:** MinIO-style health checks, Prometheus metrics and a JSON audit log.
- **Batch jobs:** bulk expire by prefix and age, queue existing objects for replication.
- **Replication:** copies new versions and delete markers to another S3-compatible store (another copy of this server, MinIO or AWS), filtered by prefix and tags.
- **Console at `/_console`:** buckets, a file browser with drag-and-drop uploads, folders, share links, public/private toggles, version history with restore, a settings page per bucket (versioning, object lock, encryption, lifecycle, replication, notifications, tags), object tags, access keys with policies, and a server page with integrity and monitoring status.
- **Access keys:** admin, read/write or read-only, each limited to chosen buckets.

**Metadata database:** MySQL or MariaDB (recommended on cPanel), or SQLite. Object bytes are always stored as files in `storage/`; the database holds names, sizes and keys.

**Tested with:** the AWS SDK for PHP, Laravel's Flysystem S3 adapter, the AWS CLI v2, MinIO `mc` and rclone. The tests ran under Apache 2.4 with PHP-FPM, at a domain root and in a sub-folder, against MySQL 8, MariaDB 10.6 and SQLite. `mc` was also checked with `mb --with-lock`, `version`, `retention`, `legalhold`, `ilm` and `encrypt`.

**Not supported:** storage-class transitions, SSE-KMS, bucket policies beyond public read or read-and-list of a whole bucket (no prefixes, conditions, Deny statements or anonymous uploads), notification targets other than webhooks, MFA delete, SigV2 and browser POST-policy uploads. A request that needs one of these is refused with `NotImplemented` rather than silently ignored or half applied.

**Left out on purpose** (they need things shared hosting does not have, or belong in other software):
- *Erasure coding, self-healing, multiple nodes or drives:* these need several disks or servers working together. Here there is one copy of the data; bitrot is detected, not repaired. Use replication to a second store for redundancy.
- *RDMA, a DRAM cache, MemKV:* hardware and long-running processes that PHP requests cannot use.
- *Iceberg tables, GraphQL, a Kubernetes operator, AI features:* separate products, not storage features.
- *FTP/SFTP, OIDC/LDAP/STS sign-in, a built-in KMS:* cPanel already offers FTP and SFTP; identity providers and key servers are separate services. Keys are managed with access keys, policies and the master key file.
- *Tiering to other stores, 50 TiB objects, S3 Select:* objects are limited by the host's disk and PHP's limits (5 GiB per upload or part by default); querying inside objects needs a query engine.

## Requirements

- PHP 8.1 or newer with `pdo_mysql` (or `pdo_sqlite`), `dom` and `hash`, plus `openssl` for encryption and `curl` for replication. All are on by default in cPanel's PHP selector.
- A MySQL or MariaDB database, created in cPanel's MySQL Databases page.
- Apache with `mod_rewrite` and `.htaccess` allowed, or LiteSpeed.

## Install on cPanel

1. Upload the folder to your home directory, outside `public_html`, for example `~/s3store`.
2. Create a subdomain such as `s3.example.com` in cPanel's Domains page. Set its document root to `s3store/public`.
3. In cPanel's **MySQL Databases** page, create a database (for example `myacct_s3store`) and a user, and give the user ALL PRIVILEGES on it.
4. In cPanel's Terminal or over SSH, run the installer once. It creates `config.php` and stops:
   ```
   cd ~/s3store
   php bin/s3store.php install
   ```
   Edit the `db` section of `config.php` with the database name, user and password, then run `php bin/s3store.php install` again. It creates the tables and prints the admin access key and secret key. Save them, because they are also your console login. It also creates the encryption master key, `s3store.key`, next to `config.php`.
5. Turn on SSL for the subdomain with AutoSSL. Then open `https://s3.example.com/_console`.
6. Add the cron jobs in cPanel's **Cron Jobs** page:
   ```
   # daily: clear abandoned uploads and apply lifecycle rules
   php ~/s3store/bin/s3store.php gc --days=7
   # every minute, only if you use replication or event notifications
   php ~/s3store/bin/s3store.php replicate
   php ~/s3store/bin/s3store.php notify
   # weekly: check stored files for damage
   php ~/s3store/bin/s3store.php scrub
   ```

**Upgrading:** upload the new files over the old ones (keep `config.php`, `s3store.key` and `storage/`) and run `php bin/s3store.php install` once. It adds new database columns and tables in place, creates the master key if there is none, and (from 2.2) seals the access keys' secrets with it; running it again changes nothing. Existing objects are kept; they count as the "null" version if you turn on versioning later.
- From 1.x or 2.0, also run `php bin/s3store.php scrub --backfill` once, to give files stored earlier a checksum.
- 2.2 adds these settings, all optional: `object_lock_max_days` (3650), `complete_keepalive_seconds` (10), `notify_queue_max` (100000), `metrics_cache_seconds` (30) and `trusted_proxies` (none). They are described below and in `config.sample.php`.
- 2.2 is stricter in two places: a bucket policy that cannot be applied exactly is refused with `NotImplemented` (2.1 could apply it to the whole bucket), and admin keys no longer take a key policy. An admin key that has one from 2.1 keeps it until you remove it on the Access keys page.

**No Terminal?** Add a one-off cron job in cPanel that runs `php ~/s3store/bin/s3store.php install > ~/s3store-install.txt 2>&1`, read the keys from that file, then delete the file and the cron job.

**SQLite instead of MySQL:** set `'db' => ['driver' => 'sqlite']` in `config.php`. It suits light use; MySQL handles concurrent uploads better.

**Sub-folder instead of a subdomain:** copy `public/index.php`, `public/.htaccess` and `public/.user.ini` into `public_html/s3`. Then change the `require` line in that `index.php` to point at `~/s3store/src/bootstrap.php`.

## Use it from Laravel

```
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
AWS_DEFAULT_REGION=us-east-1
AWS_BUCKET=my-bucket
AWS_ENDPOINT=https://s3.example.com
AWS_USE_PATH_STYLE_ENDPOINT=true
```

Use `Storage::disk('s3')` as usual. `temporaryUrl()`, `setVisibility()` and streamed uploads all work.

## Shared hosting notes

- **Apache settings:** the `.htaccess` passes the `Authorization` header to PHP-FPM. It also sets `ap_trust_cgilike_cl`, because Apache 2.4.59 and later drop the `Content-Length` header that PHP-FPM sends, and S3 clients need it. It also sets `proxy-sendcl` so chunked uploads reach PHP.
- **Upload size:** uploads stream to disk, so PHP's `upload_max_filesize` and `memory_limit` do not apply. The host's request-body limit and time limit still do. Use multipart uploads for big files, which most clients do automatically.
- **ModSecurity:** if the host's ModSecurity blocks PUT or DELETE requests, ask the host to whitelist the subdomain.
- **Debugging signatures:** set `debug_signatures` to `true` in `config.php` to log the server's canonical request when a signature fails. SSE-C keys in it are replaced with `REDACTED`.
- **Behind a proxy or CDN** (Cloudflare, or nginx in front of Apache): list the proxies' addresses or ranges in `trusted_proxies`, for example `['127.0.0.1']` or Cloudflare's published ranges. For requests from those addresses the client IP is taken from `X-Forwarded-For` (the right-most address that is not a listed proxy) and HTTPS from `X-Forwarded-Proto`. The client IP is used by `aws:SourceIp` in policies, the console's sign-in throttle and the audit log; HTTPS by `aws:SecureTransport` and SSE-C. Without the setting, PHP sees the proxy's address and, if TLS ends at the proxy, plain HTTP. (`trust_forwarded_proto` believes `X-Forwarded-Proto` from anyone; prefer `trusted_proxies`.)
- **Completing large multipart uploads:** the server copies every part into the final object before it answers, which for several GB can take longer than a proxy waits (Cloudflare gives up after 100 seconds). So, like S3, once that has taken `complete_keepalive_seconds` (10) it answers 200 at once and sends spaces until it is done, then the result. A failure after that point arrives as an `<Error>` document in the 200 response, which the AWS SDKs, `mc` and rclone report as an error. Assembling also needs free disk space equal to the object's size.
- **PHP handler:** replication and notifications can be sent right after a request only under PHP-FPM or LiteSpeed (`litespeed_finish_request`). Under other handlers (CGI, suPHP, mod_fcgid, mod_php) the cron jobs send them.
- **Clock:** signed requests must be within 15 minutes of the server clock.

## Versioning, lock, lifecycle, encryption and replication

- **Versioning** is off for a new bucket. Turn it on in the console's bucket Settings, with `mc version enable`, or with PutBucketVersioning. Older versions use disk space until you delete them or a lifecycle rule does. Suspending versioning keeps existing versions.
- **Object lock** is turned on when a bucket is created (the console's Object lock box, `mc mb --with-lock`, or `x-amz-bucket-object-lock-enabled`), or later on a versioned bucket. It cannot be turned off, and versioning cannot be suspended on such a bucket.
  - Retention can be set at most `object_lock_max_days` (3650, about ten years) ahead, per object or as a bucket default; 0 removes the limit. This stops a leaked key from locking data for centuries.
  - A key with a policy needs `s3:PutObjectRetention` or `s3:PutObjectLegalHold` to send lock headers with an upload or copy, not only `s3:PutObject`.
  - A locked version cannot be permanently deleted or have its retention shortened. Deleting without a version id still works: it adds a delete marker, and the locked data stays.
  - Governance mode can be overridden by an **admin** key that sends `x-amz-bypass-governance-retention: true`. Compliance mode cannot be overridden through this server.
  - This is not a legal WORM guarantee. Anyone who can reach the hosting account's files or database can still remove data. It protects against mistakes, buggy clients and stolen access keys.
- **Lifecycle rules** run when the daily cron job runs, so an object can outlive its rule by up to a day. In a versioned bucket, expiring an object adds a delete marker; the data itself goes once the "older versions" rule removes it. Locked versions are skipped.
- **Encryption** uses AES-256-GCM. Each object has its own key, wrapped with the master key in `s3store.key`. Ranged downloads still work.
  - **Back up `s3store.key` separately from your data.** Without it, encrypted objects cannot be read. Keep it out of `storage/`, so a copy of the data alone is useless.
  - It protects copies of the data, such as backups or a disk that leaves the building. It does not protect against someone who controls the hosting account, because the key is on the same server.
  - Unfinished multipart uploads are encrypted part by part.
  - Turning encryption on or off affects new objects only.
- **Replication** needs versioning on the source bucket.
  - Add a target and rule in the bucket's Settings page in the console, or from the command line:
    ```
    php bin/s3store.php replicate:target-add --endpoint=https://backup.example.com --bucket=backup --access-key=AK --secret-key=SK
    php bin/s3store.php replicate:rule-add mybucket TARGET_ID [--prefix=docs/] [--delete-markers] [--existing]
    ```
    The target-add command also prints an ARN, for use with PutBucketReplication. `--existing` queues the objects already in the bucket that the rule covers.
  - Changes are queued and sent by the `replicate` cron job, oldest first and in order for each key. Failed sends are retried with increasing delays.
  - `replicate:status` shows the queue and the last errors, and the console Settings page shows the queue length.
  - Permanent deletes of a specific version are not replicated, as on S3. Retention and legal hold are not copied.
  - SSE-C objects are not replicated: the server cannot read them without the customer's key.
  - Set `replicate_after_request` to `true` to also send right after each upload. This needs PHP-FPM or LiteSpeed, and it keeps a PHP process busy for up to 20 seconds.

## Tags, policies, SSE-C, notifications and monitoring

- **Tags** are set with `x-amz-tagging` on upload, PutObjectTagging, `mc tag set`, or the console's object page. Each version has its own tags (up to 10; buckets up to 50). Lifecycle and replication rules can match tags. Changing tags later does not resend an object to a replication target.
- **Key policies** use the AWS policy language. Set one on the console's Access keys page or with `php bin/s3store.php key:policy ACCESSKEY policy.json`. Example: a key that may only read and write under `photos/uploads/`:
  ```json
  {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::photos/uploads/*"},
    {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::photos",
     "Condition": {"StringLike": {"s3:prefix": ["uploads/*"]}}}
  ]}
  ```
  A policy narrows a key, never widens it: the key's bucket list and read-only flag still apply. Conditions: `StringEquals`, `StringNotEquals`, `StringLike`, `StringNotLike`, `Bool`, `IpAddress` and `NotIpAddress` on `s3:prefix`, `s3:delimiter`, `s3:max-keys`, `s3:ExistingObjectTag/…`, `s3:RequestObjectTag/…`, `aws:SourceIp`, `aws:SecureTransport` and `aws:username`.
  - Resources and condition values may use `${aws:username}` and `${aws:userid}` (both are the access key), for example `"arn:aws:s3:::home/${aws:username}/*"` gives each key its own folder. Other `${…}` variables, and IP ranges that are not valid, are refused when the policy is saved.
  - `s3:RequestObjectTag` covers the tags sent on upload and the tags in a PutObjectTagging request. `s3:ExistingObjectTag` reads the tags of the version named by `versionId`, or of the current version.
  - Admin keys take no policy: they always have full access, in the console as well. Give each app its own key that is not an admin key, and put the policy on that.
- **SSE-C:** send `x-amz-server-side-encryption-customer-algorithm/-key/-key-MD5` (the AWS SDKs and `mc --enc-c` do this). The key wraps the object's data key and is never stored, so lose it and the object is gone. Only over HTTPS (behind a proxy that ends TLS, see `trusted_proxies`). SSE-C objects are not replicated (the server cannot read them) and the console cannot download them. Multipart uploads need the key on every part and on Complete.
- **Master key rotation:** `php bin/s3store.php key:rotate-master` adds a new key to `s3store.key` and re-wraps every data key and stored secret, access keys' secrets included. Old keys keep working until you run it again with `--drop-old`. Each change to the key file is written to a new file, read back and checked before it replaces the old one, and the previous file is kept as `s3store.key.bak-DATE` for you to move offline; a full disk leaves the old file untouched. `--drop-old` refuses while any data key cannot be opened with the current key. If two databases share one key file, run `key:rotate-master --rewrap` against the other before dropping old keys.
- **Event notifications:** add a webhook on the bucket's Settings page, or use `notify:target-add` (prints an ARN for `mc event add` or PutBucketNotificationConfiguration) and `notify:rule-add`. Events: `s3:ObjectCreated:*` (Put, Copy, CompleteMultipartUpload), `s3:ObjectRemoved:*` (Delete, DeleteMarkerCreated) and `s3:ObjectAccessed:*` (Get, Head; only downloads that succeed, not 304, 412 or 416 answers), filtered by key prefix and suffix. Each POST has `Authorization: Bearer TOKEN` and `X-S3S-Signature: sha256=HMAC(body, TOKEN)`. Webhook URLs can be up to 512 characters.
  - Events are queued with the change and sent right after the request (PHP-FPM or LiteSpeed) and by the `notify` cron job.
  - A failed delivery is retried with growing delays for about 13 hours, then dropped. Later events for the same webhook wait their turn, so each webhook gets its events in order.
  - At most `notify_queue_max` (100000) events wait in the queue; while it is full, new events are dropped and a line is written to the PHP error log. This protects the database when a webhook is down for long.
- **Bitrot:** `php bin/s3store.php scrub` re-reads every stored file and compares its checksum. Damaged or missing files are listed with bucket, key and version (exit code 2), on the console's Server page and in metrics. There is one copy of the data, so restore damaged objects from a replica or backup.
  - On a large store, limit each run with `--seconds=N`: the next run carries on where the last one stopped, so a weekly cron job with a time limit still covers everything over time. `--restart` begins a new pass.
  - Objects overwritten or deleted while the scan runs are counted as "changed during the scan", not reported as missing.
- **Monitoring:**
  - `GET /minio/health/live` and `/minio/health/ready` (database and data directory) for uptime checks.
  - Set `'metrics_token' => 'long-random-string'` in `config.php`, then scrape `/minio/v2/metrics/cluster` with `Authorization: Bearer long-random-string`: bucket sizes and object counts, noncurrent versions, queue lengths, request counts by method and status, scrub results and free disk. The figures that need a database scan are reused for `metrics_cache_seconds` (30), so frequent scrapes stay cheap. Methods other than GET, HEAD, PUT, POST, DELETE and OPTIONS are counted as `OTHER`.
  - Set `'audit_log' => '/home/you/s3store-audit.log'` to log every S3 request as a JSON line (time, request id, action, path, status, error, access key, IP, user agent, duration). Console form posts (`"source": "console"`, with the form's fields) and admin commands run with `bin/s3store.php` (`"source": "cli"`) are logged there too; cron jobs and read-only commands are not. It rotates at `audit_log_max_bytes` (50 MB) keeping `audit_log_keep` (5) files.
  - No secrets are logged: no request bodies, no secret keys, webhook tokens or URLs, and the signature of a presigned URL is replaced with `REDACTED` (a logged URL must not work as a credential).

## Security

- **Secret keys** of access keys are stored sealed (AES-256-GCM) with the master key in `s3store.key`, because Signature V4 needs the raw secret and so cannot use a one-way hash. A copy of the database alone therefore gives no working keys. The trade-off: if `s3store.key` is lost, the access keys stop working along with the encrypted objects; create new ones over SSH with `key:create`. Keep `config.php`, `s3store.key` and `storage/` outside `public_html`, and back up the database privately.
- **Stored objects** are served with `Content-Security-Policy: sandbox`, so an uploaded HTML file cannot act on the console.
- **Signed headers:** every `x-amz-*` header that changes a request must be covered by the signature, so a presigned URL cannot be reused to copy objects or change ACLs.
- **XML:** request bodies with a DOCTYPE or entity declarations are refused.
- **Settings:** only admin keys, or read-write keys with access to all buckets, can change a bucket's versioning, lock, lifecycle, encryption, replication or policy.
- **Replication targets'** secret keys and webhook tokens are sealed with the master key in the same way. Only admins can add targets, through the console or the command line.
- **Admin keys** can sign in to the console and change everything. Give apps keys that are not admin keys, limited to their buckets, with a policy where needed.
- **This code is new.** It has not run in production. Test it on your host before storing sensitive records.

## Commands

```
php bin/s3store.php key:create --name=app --buckets=uploads [--readonly] [--admin]
php bin/s3store.php key:list
php bin/s3store.php key:disable ACCESSKEY
php bin/s3store.php gc --days=7          # also applies lifecycle rules
php bin/s3store.php lifecycle            # lifecycle rules only; --days-ahead=N simulates N days later, for testing rules
php bin/s3store.php replicate            # send queued replication
php bin/s3store.php replicate:target-add | replicate:target-list | replicate:target-delete ID
php bin/s3store.php replicate:rule-add BUCKET TARGET_ID | replicate:rule-delete BUCKET | replicate:status
php bin/s3store.php key:policy ACCESSKEY policy.json | key:policy ACCESSKEY --show | --clear   # not for admin keys
php bin/s3store.php key:peer ACCESSKEY on|off   # mark a replication peer's key (two-way replication)
php bin/s3store.php notify               # send queued event notifications
php bin/s3store.php notify:target-add --endpoint=URL [--token=SECRET] | notify:target-list | notify:target-delete ID
php bin/s3store.php notify:rule-add BUCKET TARGET_ID [--events=s3:ObjectCreated:*,...] [--prefix=P] [--suffix=S]
php bin/s3store.php notify:rule-delete BUCKET | notify:status
php bin/s3store.php scrub [--seconds=N] [--restart] [--backfill]   # a run stopped by --seconds is continued by the next
php bin/s3store.php batch:expire BUCKET [--prefix=P] [--older-than=DAYS] [--dry-run]
php bin/s3store.php batch:replicate BUCKET [--prefix=P]
php bin/s3store.php key:rotate-master [--drop-old | --rewrap]
php bin/s3store.php check
```

## Tests

`tests/docker` holds Apache with PHP-FPM backends: port 8089 (SQLite), 8091 (sub-folder install), 8092 (MariaDB 10.6) and 8093 (MySQL 8).

- `tests/sdk_test.php` holds 86 end-to-end checks of the core API.
- `tests/features_test.php` holds 89 checks of versioning, object lock, lifecycle, encryption and replication.
- `tests/round3_test.php` holds 69 checks of tags, key policies, SSE-C, event notifications (using `tests/docker/hook.php` as the receiver: `docker compose exec -d php php -S 0.0.0.0:9099 /app/tests/docker/hook.php`), scrub, health/metrics/audit, batch jobs and key rotation.
- `tests/review_test.php` holds 122 checks of the fixes in 2.2: bucket policies, audit redaction, the object lock limit, sealed secrets, master key file safety, slow multipart completes, scrub resume, events, key policies, metrics, proxies, log redaction and races. It uses `tests/docker/review_helper.php` inside the containers to break things on purpose (a full disk, a lost file, a slow part).

The feature tests need a few environment variables, described at the top of the file. They drive the command-line tool through `docker compose exec`, check that no plaintext reaches the blob files, and replicate to another of the test servers.

```
cd tests && composer install
cd docker && docker compose up -d
docker compose exec -u www-data php php /app/bin/s3store.php install
php ../sdk_test.php http://localhost:8089 ADMIN_AK ADMIN_SK READONLY_AK READONLY_SK
```

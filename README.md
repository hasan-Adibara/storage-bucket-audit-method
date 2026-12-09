# Storage Bucket Audit Method

Object storage is the highest-yield hour in any cloud security review. In under sixty minutes I routinely find client data -- backups, exports, PII dumps -- where every other check that day produced theoretical risk. My thesis: teams hold three beliefs about buckets that are all wrong in practice, and every real finding in this category descends from one of the three. The audit method is therefore mostly a structured demolition of assumptions, not a scan. Storage findings also tend to be the only ones where I can point at the actual data during the debrief, which is why they are usually the finding that moves budget.

## The three assumptions that cost real money

First assumption: Block Public Access means no public access. In reality it was never applied at the account level, or a bucket policy grants access to principals outside the organization, or an object-level ACL from 2018 still carries permissions the policy view does not show. Second assumption: signed URLs and SAS tokens are safe because they expire. A presigned URL with a week of expiry and full permissions, or a SAS token baked into a mobile application for account-holder-less convenience, is effectively permanent public access that bypasses every access control decision and most logging. Third assumption: 403 on listing means the bucket is closed. Objects are still readable if you can guess or leak their names, and names follow conventions -- `backup.sql`, `dump-2024.zip`, `users-export.csv`. Each of these three has cost a real client a real disclosure during my engagements. The second-order meaning: access is compositional, and every check that looks at one layer only is blind to the intersection where the actual exposure lives.

## Discovery is four sources, not one

Bucket names are semi-guessable, which is exactly why discovery works. I pull from four places: JavaScript bundles and mobile applications reference storage endpoints directly, and the frontend ships to everyone including attackers; DNS records and certificate transparency logs reveal storage-shaped subdomains that the main site never links; naming conventions extrapolate -- find one bucket and `company-backups`, `company-prod-eu-media`, `company-exports` are all candidates; and CI configuration, Terraform files, and public repositories name buckets in plain text. The fourth source is the one teams forget, and it is the most reliable, because infrastructure code is written to be read by machines and ends up being read by me. During external engagements I also check response headers on the main application for `x-amz-request-id` and storage-shaped error strings that fingerprint the backing store.

## Per-platform mechanics that actually matter

For S3: anonymous listing and object reads with `--no-sign-request`, bucket policy and ACL review where credentials are held, Block Public Access verified at both account and bucket level, and the S3 access points that quietly carry their own policies. For Azure Blob: the container public access level, whether shared key authorization is still allowed account-wide, and any SAS tokens recovered from code, logs, or configuration -- check the permissions and expiry fields, not just existence. For GCS: `gsutil iam get` looking for `allUsers` and `allAuthenticatedUsers`, and whether uniform bucket-level access is enforced, because without it the union of IAM and legacy ACLs applies and the union is always wider than either. The cross-platform question is identical: given no credentials, given leaked low-privilege credentials, and given a leaked token, what can I reach?

## Presigned URLs and SAS are the modern perimeter

This deserves emphasis because it is where the category has moved. Ten years ago the finding was a public bucket; today the bucket is closed and the finding is a long-lived token minted by application code. The mechanism: the application generates a signed URL for a legitimate purpose -- an invoice download, a media thumbnail -- and either signs it with excessive validity or embeds signing capability somewhere it leaks. Defenders monitor the bucket; nobody monitors the signature issuance. The second-order meaning is that the security boundary moved from storage configuration into application code, which means the storage team and the application team must share one threat model, and in most organizations they have never been in the same meeting. When I find presigning logic, I review the expiry, the permissions, and whether the signing path can be induced to sign arbitrary keys.

## Write access changes the severity class

Read exposure leaks data; write access is a different animal. A bucket that allows anonymous or over-broad writes serves attacker-controlled content on your domain or CDN, which converts directly into stored XSS, cache poisoning of downstream proxies, or malicious file distribution under your brand. I test writes carefully and only on engagement-approved targets, using a canary object I remove immediately. Public write on a bucket that backs a website is a critical finding regardless of whether the bucket "contains anything sensitive", because the bucket has become an upload endpoint into your content delivery path. Second-order point: severity in storage findings follows what the bucket is connected to, not what it contains.

## Logging determines whether you ever learn

Server access logging and data event logging are off by default on most platforms, and unauthenticated access to a public bucket generates exactly the logs nobody configured. An exfiltration through presigned URLs may appear only as normal `GetObject` traffic unless volume analytics exist. I close every audit by answering the same question: if 40 GB left this bucket tonight, which record would tell you, and when?

## Closing

Bucket audits are cheap, fast, and embarrassing by design -- the exposure is always simpler than anyone wants to admit. Run the three-assumption demolition on every account, every year, because the drift never stops.

-- Your buckets are as public as the loosest token you have ever minted, and tokens do not appear in any configuration review.

# Storage Bucket Audit Method

The method I use to audit object storage exposure across S3, Azure Blob Storage and Google Cloud Storage during engagements. Storage is consistently the highest-yield data-exposure check in cloud reviews: it takes under an hour to test properly, and the findings tend to be client data rather than theoretical risk.

## Where the assumptions break Teams

assume three things about buckets that are all wrong in practice. They assume Block Public Access means no public access, when bucket policies can still grant access to principals outside the org, ACLs can still be permissive on individual objects, and the setting was never applied at account level in the first place. They assume signed URLs are safe, when SAS tokens and presigned URLs with long expiry and full permissions are effectively permanent public access that bypasses every logging and access control decision. They assume buckets are unlistable because listing returns 403, when individual objects are still readable by guessed or leaked name. Each assumption has cost a real client real money.

## How I approach discovery

Bucket names are semi-guessable and discoverable. Work four sources: JS bundles and mobile apps reference storage endpoints directly; DNS and certificate transparency reveal storage-shaped subdomains; naming conventions extrapolate (`company- backups`, `company-prod-eu-media`); and CI or Terraform in public repos names buckets in plain text. For S3, test anonymous access with `aws s3 ls s3://bucket --no-sign-request` and `curl -I` on objects; check `aws s3api get-bucket-policy` and `get-bucket-acl` where you hold credentials, and verify Block Public Access at both account and bucket level with `get-public-access-block`. For Azure, container public access levels plus a review of any SAS tokens found in code or logs; for GCS, `gsutil iam get` looking for `allUsers` and `allAuthenticatedUsers` bindings and whether uniform bucket-level access is enforced.

## Triage:

what is actually in there Exposure severity is content-driven, so triage matters more than the access control finding itself. A public bucket of CSS files is a CIS line item; a public bucket of database dumps is an incident. Sample minimally: list keys (if listing works), read a handful of objects by extension pattern, look for `.sql`, `.bak`, `dump`, `export`, credential-shaped filenames. I once found internal HR documents in a "public website assets" bucket that had drifted over five years; the drift was invisible to the team because nobody ever listed the whole bucket again after launch. That is the actual failure mode: not a bad policy, but no re-baseline.

## What scanners miss CSPM tools

check configuration, not reachability from outside. They will not catch a bucket that is private but exposed through a misconfigured CloudFront origin with an open origin-access path, an application that proxies arbitrary bucket keys (a path traversal into the bucket), or a presigned URL generator that signs whatever the client asks for. Test the application layer against the bucket, not just the bucket against the internet. Also verify that exposure you find is actually internet- reachable rather than VPC-endpoint-only; I have retracted findings by testing from outside the network boundary before reporting.

## Detection

and reporting angle Prove exposure with one harmless read - a HEAD request or a one-byte fetch - and capture the response headers as evidence. Never enumerate-and-dump; it is unnecessary, it is a legal problem, and it reads as unprofessional in a report. Distinguish publicly listable from publicly readable in both finding text and severity; they are different risks with different fixes. Recommendation order: kill public access, kill listing, then audit content and rotate anything credential-shaped that was reachable.

Scope and authorization. Only test storage you are authorized to assess, and confirm whether anonymously accessible client data may be sampled as part of the engagement. Evidence capture should avoid retaining third- party personal data in your notes.
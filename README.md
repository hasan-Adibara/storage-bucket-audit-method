# Storage bucket audit method: three assumptions, demolished in an hour

Object storage is the highest-yield hour in any cloud security review. In under sixty minutes I routinely find client data -- backups, exports, PII dumps -- where every other check that day produced theoretical risk. My thesis: teams hold three beliefs about buckets that are all wrong in practice, and every real finding in this category descends from one of them. The audit method is therefore mostly a structured demolition of assumptions, not a scan. Storage findings also tend to be the only ones where I can point at the actual data during the debrief, which is why they are usually the finding that moves budget.

The mental model I carry into every bucket audit is bucket half-life. A bucket's exposure is not a property you measure once; it is a decaying-or-compounding quantity with a lifetime measured in years. Names leak into JS bundles and repos (day one), tokens with long expiries get minted (month three), objects accrete and nobody re-reviews the policy (year two), and the ACL from the 2018 migration outlives the team that wrote it. A presigned URL with a 2030 expiry has a half-life of four-plus years. Every check in the audit is really a question about some object's half-life: who minted it, when does it decay, and what keeps it alive.

## The three assumptions that cost real money

First assumption: Block Public Access means no public access. In reality it was never applied at the account level, or a bucket policy grants access to principals outside the organization, or an object-level ACL from 2018 still carries permissions the policy view does not show. Second assumption: signed URLs and SAS tokens are safe because they expire. A presigned URL with a week of validity and full permissions, or a SAS token baked into a mobile application for convenience, is effectively permanent public access. Third assumption: 403 on listing means the bucket is closed. Objects remain readable if you can guess or leak their names, and names follow conventions -- `backup.sql`, `dump-2024.zip`, `users-export.csv`. Each of these three has cost a real client a real disclosure during my engagements. The common thread: access is compositional, and every check that looks at one layer only is blind to the intersection where the actual exposure lives.

## Discovery is four sources, not one

Bucket names are semi-guessable, which is exactly why discovery works. I pull from four places. JavaScript bundles and mobile applications reference storage endpoints directly, and the frontend ships to everyone including attackers; DNS records and certificate-transparency logs reveal storage-shaped subdomains the main site never links; naming conventions extrapolate -- find one bucket and `company-backups`, `company-prod-eu-media`, `company-exports` are all candidates; and CI configuration, Terraform files, and public repositories name buckets in plain text. The fourth source is the one teams forget, and it is the most reliable: infrastructure code is written to be read by machines and ends up being read by me. The probing itself is deliberately low-noise and scripted:

```
    for b in $(cat bucket-names.txt); do
      aws s3 ls "s3://$b" --no-sign-request --only-show-errors \
        && echo "[LISTABLE] $b"
      curl -so /dev/null -w "%{http_code} $b\n" \
        "https://$b.s3.amazonaws.com/?list-type=2&max-keys=1"
    done

    az storage container list --account-name storagexyz --auth-mode key 2>/dev/null \
      || az storage container list --account-name storagexyz --public-access blob
```

Status codes carry meaning here: 200 on a ListObjects V2 query is an open listing, 403 with `AccessDenied` in the XML body is closed to listing but says nothing about object reads, and 404 versus 403 on a HEAD to `bucket.s3.region.amazonaws.com/dump.sql` is a name-existence oracle attackers use when names are leaked elsewhere. During external engagements I also check response headers on the main application for `x-amz-request-id` and storage-shaped error strings that fingerprint the backing store.

## Decision points

Fork one: probe a name list you built or ask for the inventory. The tempting option is asking -- the client can export a bucket list in a minute, and it feels more responsible. Wrong turn for an *external* review: the inventory answers a different question than the attacker's. The attacker has no inventory; they have guesses from JS bundles and CT logs. If you only audit what the client listed, you audit the managed estate and miss the orphaned buckets created by departed engineers -- which, in my experience, hold the 2019 database dumps. Build the guess list first, diff it against the inventory afterward, and the buckets in the guess list but not the inventory are your headline findings.

Fork two, on a 403 listing: probe object names or stop. The tempting option is brute-forcing common names with a big wordlist -- thousands of HEADs against the bucket. Wrong twice over: at even 50 requests/s against S3 you generate a distinctive anonymous-request pattern, and 404-vs-403 probing of a bucket that logs to the client's SIEM is the loudest thing you will do all week, for a technique whose hit rate on real engagements is low. The right move: probe only names leaked from the four discovery sources, plus a curated list of a couple dozen convention names, then stop. The leaked-name case is where the oracle actually pays.

Fork three, on finding readable sensitive objects: enumerate everything or sample. Full listing of a 2-million-object bucket is tempting for the report's object count. But mass anonymous GETs at any speed become a real traffic pattern the CDN in front of the bucket may throttle or alert on, and your evidence file does not need two million rows. List once (cheap, one request), then GET a bounded sample -- a handful of objects, hashed, timestamped, removed from local storage after evidence capture.

## The arithmetic of guessing and expiry

Some numbers to keep the intuition honest. Bucket-name guessing without leaks: S3 names are 3-63 characters, and a company-specific namespace plus convention words gives maybe a few hundred high-probability candidates -- which is why convention guessing works at all. Pure random guessing against even a 10^6-candidate namespace at 50 req/s would take about 5.5 hours for one bucket name -- which is why nobody does it and why leaked names dominate every real finding. Presigned expiry math: `X-Amz-Expires` is capped at 604800 seconds (7 days) for SigV4, but a token minted weekly by a cron job is a permanent credential in aggregate -- 52 mintings a year of 7-day validity is functionally 365-day coverage. SAS tokens via `generate-sas` have no such platform cap: `--expiry 2030-01-01` is a four-year credential, and I have collected ones older than that. And the exfiltration rate question: a 40 GB backup over a 100 Mbps connection takes about 53 minutes -- inside one logging rotation window on most default configs, which is exactly why the logging section below matters.

## Per-platform mechanics that actually matter

For S3: anonymous listing and object reads with `--no-sign-request`, bucket policy and ACL review where credentials are held, Block Public Access verified at both account and bucket level, and the S3 access points that quietly carry their own policies. For Azure Blob: the container public access level, whether shared key authorization is still allowed account-wide (the `allowSharedKeyAccess` property -- disabling it forces Azure AD auth and expires the whole SAS-token economy), and any SAS tokens recovered from code, logs, or configuration -- check the permissions (`sp=rl` versus `sp=rwdlacup`) and expiry (`se=`) fields, not just existence; a service SAS with `sp=racwdl` and a far expiry is a standing API key. For GCS: `gsutil iam get` looking for `allUsers` and `allAuthenticatedUsers`, and whether uniform bucket-level access is enforced, because without it the union of IAM and legacy ACLs applies, and the union is always wider than either.

## Presigned URLs and SAS are the modern perimeter

This deserves emphasis because it is where the category has moved. Ten years ago the finding was a public bucket; today the bucket is closed and the finding is a long-lived token minted by application code. The mechanism: the application generates a signed URL for a legitimate purpose -- an invoice download, a media thumbnail -- and either signs it with excessive validity or embeds signing capability somewhere it leaks. Defenders monitor the bucket; nobody monitors the signature issuance. On the wire, the danger is invisible: a presigned GET is a normal query string (`X-Amz-Signature`, `X-Amz-Expires`, `X-Amz-Credential`) carried by an ordinary client, indistinguishable from a CDN fetch in access logs. The security boundary has moved from storage configuration into application code, which means the storage team and the application team must share one threat model, and in most organizations they have never been in the same meeting. When I find presigning logic, I review the expiry, the permissions attached, and whether the signing endpoint can be induced to sign arbitrary keys -- the last one turns a benign invoice service into an arbitrary-object-read oracle. The minting side is one command:

```
    az storage blob generate-sas --account-name appstorage \
      --container-name invoices -n demo.pdf --permissions r \
      --expiry 2030-01-01 --auth-mode key
    # sp=r, se=2030-01-01: a four-year credential issued by a single invocation
```

## Write access changes the severity class

Read exposure leaks data; write access is a different animal. A bucket that allows anonymous or over-broad writes serves attacker-controlled content on your domain or CDN, which converts directly into stored XSS, cache poisoning of downstream proxies, or malicious file distribution under your brand. I test writes carefully and only on engagement-approved targets, using a canary object I remove immediately. Public write on a bucket that backs a website is a critical finding regardless of whether the bucket contains anything sensitive, because the bucket has become an upload endpoint into your content delivery path.

## Logging determines whether you ever learn

Server access logging and data event logging are off by default on most platforms, and unauthenticated access to a public bucket generates exactly the logs nobody configured. An exfiltration through presigned URLs may appear only as normal `GetObject` traffic unless volume analytics exist. The telemetry that does exist is concrete: S3 server access logs carry the `operation` field (REST.GET.OBJECT versus REST.GET.BUCKET), the requester's identity (Anonymous means no credential at all), and the HTTP referrer; CloudTrail S3 data events add `userIdentity.type` and `errorCode`; Azure Storage analytics distinguish anonymous requests with `AuthenticationType` empty in `$logs` entries.

| Exposure class | Detection signal | Where it lives | Usual gap |
|---|---|---|---|
| Anonymous listing/reads | requester = Anonymous, REST.GET.OBJECT spikes | S3 access logs / CloudTrail data events | data events disabled |
| Long-lived presigned URLs | GETs with far-future `X-Amz-Expires` issuance | app logs, not storage logs | issuance unmonitored |
| Public-write abuse | unexpected PUT + new object types | CloudTrail `PutObject` data events | no baseline of object families |
| Cross-principal policy grants | `SetBucketPolicy` with foreign ARN | CloudTrail management events | no alert on policy changes |
| SAS token abuse | storage `$logs` with SAS-signed auth from new IPs | Azure `$logs` / diagnostic settings | 7-day default retention |

## What the audit costs the attacker, and where it gets loud

Noise accounting for bucket work is straightforward and worth planning around. Anonymous listing of a handful of candidate buckets: single-digit requests each, invisible. Name-existence HEAD probes against unlogged buckets: free; against logged ones: a distinctive anonymous-request cluster. The loud tiers are mass object GETs (a volume signature) and anything involving writes (a PUT is a data event many SOCs watch for since it is the stored-XSS primitive). On engagements where the client's storage sits behind CloudFront, the loudest step of all is probing through the CDN, because CDN logs are often shipped more aggressively than origin logs -- go direct to the storage endpoint where the SOW allows.

## Failure modes and how they read from the wire

The audit fails in specific, recognizable ways. The false negative: your probe returns 403 and you mark the bucket closed, but a leaked SAS token from the mobile app would have opened it -- the wrong recovery is trusting one unauthenticated response; the right one is finishing the token-harvest pass before pronouncing on any bucket. The false positive: the 200 on listing turns out to be a benchmark or test bucket with nothing real -- wrong recovery is reporting "open bucket, critical" and losing credibility in the debrief; right recovery is sampling contents and grading severity by what the bucket actually holds. The pagination trap: `aws s3 ls` on a huge bucket truncates to the first 1,000 keys in raw ListObjects without a paginator, and a reviewer who samples the first page concludes "no PII here" while page 4,000 holds the exports. And the evidence failure: captured objects left in a local folder that later syncs -- every audit needs a deletion step in the script itself. Each of these failures has burned me once; the method exists so they burn me only once.

One engagement explains why I still do this manually: the automated posture scanner reported zero public buckets -- correctly. The manual pass found a presigning microservice whose expiry parameter was read directly from the user query string, capped loosely in one code path and not at all in the retry path. Every bucket was closed; every token was forgeable in validity; the scanner measured configuration and the exposure lived in one line of application code. Configuration scanners measure the bucket. The attacker measures the token.

## Steel-manning the defense: cloud storage defenses at their strongest, then the drift

State the defense better than the CSP docs do. A well-run storage estate is genuinely hard to enter: AWS Block Public Access enforced at both account and bucket levels with `aws:SecureTransport` required, Azure `allowSharedKeyAccess=false` killing the entire SAS economy in favor of Azure AD with RBAC scopes and short-lived user-delegation SAS, GCS uniform bucket-level access with `publicAccessPrevention`, and presigned issuance wrapped in an application service that caps expiry server-side.

The bypass evolution, then, is not against those controls but around their adoption boundary. Round one: public buckets -- answered by BPA and PUP. Round two: legacy ACLs and per-object grants surviving under the new policy layer. Round three: long-lived signed tokens minted legitimately by application code -- the modern finding, because token issuance is an application-layer behavior that no storage scanner sees. Round four, current: signing logic itself exposed -- a presigning endpoint accepting attacker-chosen keys or expiry values, converting the storage service into an arbitrary-read oracle. Where does the defense genuinely hold? On estates where storage configuration and token issuance are governed together. Where it fails: at the seam between the storage team's controls and the application team's code.

## The whole path once: one presigned URL, from signing code to exfiltrated backup

Follow a single artifact: a presigned GET for `backups/db-dump-2026.sql` minted by an invoice microservice.

1. Request, "user action -> signing call": the application asks the storage SDK to sign a URL for an invoice;.
2. Signing, "key + expiry -> signature":.
3. Delivery, "URL -> world":.
4. Use, "URL -> storage": a GET arrives at the bucket; storage sees an authenticated request -- `AuthenticationType` shows the access key, not Anonymous -- and logs it as ordinary traffic.
5. Exfiltration, "GET -> data out": 40 GB over 100 Mbps is roughly 53 minutes, inside one log rotation window on default configs.
6. The defender's gap, "data out -> nothing": the SIEM watched for Anonymous reads; this request was signed. The only record tying the download to the leak is the referrer or volume anomaly -- if volume analytics exist at all.


## The same weakness, three tiers of attacker

A script kiddie runs a bucket-fuzzing wordlist tool against the company namespace, posts screenshots of anything listing, and moves on -- loud, anonymous, and usually stopped by BPA if the estate has any hygiene.

An organized intrusion set harvests tokens first: JS bundles, mobile decompilation, CI variables, support-ticket leaks -- and uses existing signed URLs so no anomalous authentication pattern ever appears. Defenders see ordinary authenticated traffic; the tell is which objects, not how many.

The advanced actor mints rather than harvests: one induced call to the exposed signing endpoint produces a fresh URL for any object, attributed to the application's own credentials, indistinguishable from the app doing its job. Prediction: tier one fires Anonymous alerts, tier two triggers volume baselines, tier three fires nothing ever -- the only control that would catch it is issuance-side review, which almost nobody runs.

## A detection rule for the minting side

The issuance-anomaly rule I deploy where presigning exists, in KQL over application logs:

```kql
AppServiceHTTPLogs
| where Url contains "presign" or Url contains "generate-sas"
| extend Key = extract(@"key=([^&]+)", 1, Url),
 Expiry = toint(extract(@"expires=(\d+)", 1, Url))
| where Expiry > 86400 or isempty(Key)
| extend Verdict = iff(Expiry > 604800, "over-cap expiry",
 iff(isempty(Key), "arbitrary key", "extended"))
| project TimeGenerated, ClientIP, Key, Expiry, Verdict
```

The false-positive budget: legitimate long-lived media links (video platform signatures at 24 hours, CDN warm-up links) will trip the extended verdict;. The over-cap and arbitrary-key verdicts are near-zero-FP because no legitimate application path needs a 7-day-plus signature or a missing key parameter -- those exist only when the retry path or an attacker controls the parameters.

## What I would hunt next

Three adjacent surfaces. First, the token issuers' own endpoints: every presigning service, upload-url generator, and import wizard is an unauthenticated-or-barely-authenticated signing oracle, and I would enumerate them per estate the way enumerating buckets used to work. Second, storage-side event notification chains: S3 event notifications and Azure Event Grid subscriptions pushing bucket changes into functions and queues -- a public-write bucket with a downstream processor is a code-execution pipeline, and the write is only the first hop. Third, the backup and export pipelines specifically: they hold the crown jewels and run on schedules nobody reviews. The instinct to generalize: the industry spent a decade securing where data rests, and the exposure moved to where credentials are minted -- every control that guards the bucket and none that guard the signature is defending the empty half of the problem.



## Closing

Bucket audits are cheap, fast, and embarrassing by design -- the exposure is always simpler than anyone wants to admit. Run the three-assumption demolition on every account, every year, because the drift never stops.

## Proof of concept

`v5-poc/storage-bucket-audit-method-poc.py` is the audit method as a checker: it grades each bucket in an inventory CSV against the three assumptions (public read, public write, logging/encryption), grades the minting side (presign default expiry and methods), and can run an unauthenticated HEAD/GET probe against a bucket you own. The grader core:

```
if row["public_write"].upper() == "Y":
    flags.append("PUBLIC-WRITE")     # different finding class entirely
if row["public_read"].upper() == "Y":
    flags.append("public-read")
if row["logging"].upper() != "Y":
    flags.append("no-logging")
...
risky = days > 7 or set(methods) - {"GET"}   # presign minting side
```

Expected output: one `[audit]` line per bucket (the fixture grades uploads-zone F on PUBLIC-WRITE, web-assets D on public-read plus no-logging), a `[presign]` line for the 30-day PUT/DELETE minting policy, then `[score]`.

## The lab

`v5-lab/storage-bucket-audit-method-lab.yml` runs a local MinIO so the live-probe logic can be exercised without touching a cloud account: create a public bucket in its console and point `--live --url` at it; the offline CSV audit needs no services.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

## The senior layer

### When the estate gets big
Public-bucket enumeration is the entry ticket; the senior surface is *the access-decision matrix* — for each bucket: which principals (IAM, resource policy, ACL) can do which operations, and where the effective access contradicts the intent. At scale the misconfigurations are usually permission-granular: `s3:GetObject` public by design, `s3:PutObject` public by accident, and `s3:ListBucket` quietly turning a "hidden" object store into a directory.

### The harder version
Three lines past the matrix: *presigned-URL review* (which code paths generate them, with what expiry and what scope — the presigned upload that grants unrestricted prefix writes is the modern equivalent of a world-writable directory), *the cross-boundary paths* (bucket policies trusting an OIDC provider or a partner account — the confused-deputy edges), and *the data-classification overlay* (which of the reachable buckets hold what — the finding's severity is the data's value, and the senior audit maps content class to exposure, not just exposure alone). The advanced proof is a demonstrated read of one sensitive object through each over-grant path, from an unauthenticated position where possible.

### The neighboring repos
The over-grant review method is `iam-least-privilege-playbook`; the cloud peers are `aws-security-review-notes` / `azure-security-review-notes` / `gcp-security-review-notes`; the leaked-credential angle pairs with `secrets-detection-pipeline`.

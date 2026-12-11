# LAB-ONLY: audits storage-bucket inventory you collected from your own lab
# accounts (or the fixture this script writes). The default mode reads local
# files only. The optional live mode performs unauthenticated HEAD/GET probes
# -- the same request any browser makes -- against buckets the operator
# explicitly names on the command line. Never point it at buckets you do not
# own or have written authorization to test.
#
# What it proves (defensive artifact -- the POC is the audit method):
#   1. The three assumptions from the README are checkable per bucket:
#      public read, public write, and logging. One CSV row per bucket is
#      enough to grade the estate.
#   2. Presigned URLs and SAS are the modern perimeter: the audit grades the
#      minting side (default expiry, writable methods) because a bucket with
#      a tight ACL and a 7-day presign policy is still exposed.
#   3. Write access changes the severity class: public-write or
#      list+write on a bucket feeding a public web path is a different
#      finding class than read-only exposure.
#
# Expected output shape:
#   [audit] backups-prod        s3     read=N write=N logging=Y grade=A
#   [audit] web-assets          s3     read=Y write=N logging=N grade=D  public-read no-logging
#   [audit] uploads-zone        s3     read=Y write=Y logging=N grade=F  PUBLIC-WRITE
#   [score] 3 buckets: 1 A, 0 B, 0 C, 1 D, 1 F
#   [presign] uploads-zone expiry=30d methods=GET+PUT+DELETE
#
# Run: python storage-bucket-audit-method-poc.py            (fixture + audit)
#      python storage-bucket-audit-method-poc.py --inventory my.csv
# Live probe (own buckets only):
#      python storage-bucket-audit-method-poc.py --live --url https://my.s3.amazonaws.com

import argparse
import csv
import os
import urllib.request

FIXTURE = [
    # name, provider, public_read, public_write, logging, encryption,
    # presign_default_days, presign_methods
    ["backups-prod", "s3", "N", "N", "Y", "Y", "1", "GET"],
    ["web-assets", "s3", "Y", "N", "N", "Y", "7", "GET"],
    ["uploads-zone", "s3", "Y", "Y", "N", "N", "30", "GET,PUT,DELETE"],
]
HEADER = ["name", "provider", "public_read", "public_write", "logging",
          "encryption", "presign_default_days", "presign_methods"]


def write_fixture(path):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(HEADER)
        w.writerows(FIXTURE)


def grade(row):
    """Grade one bucket. Write access dominates: it changes the class of
    the finding (content injection into a web path), not just its score."""
    flags = []
    if row["public_write"].upper() == "Y":
        flags.append("PUBLIC-WRITE")
    if row["public_read"].upper() == "Y":
        flags.append("public-read")
    if row["logging"].upper() != "Y":
        flags.append("no-logging")
    if row["encryption"].upper() != "Y":
        flags.append("no-encryption")
    if flags and "PUBLIC-WRITE" in flags:
        return "F", flags
    if "public-read" in flags and "no-logging" in flags:
        return "D", flags
    if flags:
        return "C", flags
    return "A", flags


def check_presign(row):
    """The minting side: a locked-down bucket with a generous presign
    default is exposed anyway. Flag >7d defaults or non-GET methods."""
    try:
        days = int(row["presign_default_days"] or 0)
    except ValueError:
        days = 0
    methods = [m.strip().upper() for m in row["presign_methods"].split(",")]
    risky = days > 7 or set(methods) - {"GET"}
    return risky, days, methods


def live_probe(url):
    """Unauthenticated HEAD, then GET only if HEAD is not allowed. This is
    the same request a browser makes; it never authenticates and never
    writes. Return (readable, listable) booleans."""
    readable = listable = False
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=5) as r:
            readable = r.status == 200
    except Exception:
        readable = False
    if readable and url.rstrip("/").endswith(".com"):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                body = r.read(4096).decode(errors="replace")
                listable = "<ListBucketResult" in body
        except Exception:
            listable = False
    return readable, listable


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--inventory", default="buckets_fixture.csv")
    ap.add_argument("--live", action="store_true",
                    help="also probe --url unauthenticated (own buckets only)")
    ap.add_argument("--url")
    args = ap.parse_args()

    if args.live:
        if not args.url:
            print("[live] --live requires --url (your own bucket only)")
            return
        readable, listable = live_probe(args.url)
        print("[live] %s readable=%s listable=%s" % (args.url, readable, listable))
        if listable:
            print("[live] LISTABLE: anonymous enumeration of object keys is "
              "recon the defender never sees in application logs")

    if not os.path.exists(args.inventory):
        print("[fixture] writing %s" % args.inventory)
        write_fixture(args.inventory)

    with open(args.inventory, newline="") as fh:
        rows = list(csv.DictReader(fh))

    tally = {}
    presign_hits = []
    for row in rows:
        g, flags = grade(row)
        tally[g] = tally.get(g, 0) + 1
        print("[audit] %-18s %-6s read=%s write=%s logging=%s grade=%s %s"
              % (row["name"], row["provider"], row["public_read"],
                 row["public_write"], row["logging"], g,
                 (" ".join(flags)) if flags else ""))
        risky, days, methods = check_presign(row)
        if risky:
            presign_hits.append(row["name"])
            print("[presign] %-18s expiry=%sd methods=%s -- the minting "
                  "side is the exposure, not the ACL" % (row["name"], days,
                                                         "+".join(methods)))

    order = ["A", "B", "C", "D", "F"]
    print("[score] %d buckets: %s" % (len(rows), ", ".join(
        "%d %s" % (tally.get(k, 0), k) for k in order)))
    if presign_hits:
        print("[presign] minting-side findings: %s" % ", ".join(presign_hits))
    if tally.get("F"):
        print("[verdict] F-grade buckets are write-class findings -- treat "
              "as incident-adjacent, not hardening backlog")


if __name__ == "__main__":
    main()

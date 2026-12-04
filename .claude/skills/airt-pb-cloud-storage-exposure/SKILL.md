---
name: airt-pb-cloud-storage-exposure
description: Test playbook for publicly listable cloud storage named after the target in AIRT runs. Use with check_cloud_exposure; AWS S3, Azure Blob and Google Cloud Storage names built from in-scope hosts.
---

# Cloud storage exposure

Closes: `cloud_storage_exposure` on HOST surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every in-scope host has this cell. Storage names in page source, redirects or CNAME records are stronger leads than guessed names.
- Run `check_cloud_exposure` (optionally for one host). It needs the cloud_checks power; requests go to the cloud provider, never to the target.
- A name that matches is a lead until the analyst confirms who owns it.

## Families
- `name_enumeration` (Name enumeration): AIRT builds a small set of candidate names from the host labels and the catalog suffixes. Read: `exists_private` means the name is taken, by someone.
- `anonymous_listing` (Anonymous listing): One unauthenticated listing request per candidate and provider. Read: `public_listing` is a hit; 403 is a working defence.
- `anonymous_read` (Anonymous read): Whether a listed object can be fetched without credentials. AIRT does not download objects. Read: the listing's key count is the evidence; the analyst decides on any read.

## Proof
- validate_finding with the check_cloud_exposure evidence ID and `expect_regex` for the fact line, for example `cloud public_listing aws_s3`. AIRT asks again.
- Tags: CWE-552 or CWE-668, OWASP A01:2021 or A05:2021. Severity depends on what is listed; owner confirmation comes first.

## Traps
- A storage name built from the client's name can belong to an unrelated company: never report without the analyst confirming the owner.
- A public listing of a website's static assets is often intended.

## Chain ideas
- Listed backups or configuration files: `exposed_files` and `info_disclosure`, after the owner is confirmed.
- A storage host referenced by the app and no longer existing: `subdomain_takeover`.

## Safe limits
- Never write to, delete from or download from storage. Listing is the limit.
- The candidate list is capped (30 names). Do not ask the analyst to raise it mid-run.

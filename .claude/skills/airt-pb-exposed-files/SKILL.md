---
name: airt-pb-exposed-files
description: Test playbook for files a web service should not serve in AIRT runs. Use with discover_content on each in-scope web service; source-control metadata, backups, configuration and environment files.
---

# Exposed files

Closes: `exposed_files` on SERVICE surfaces (see `inventory` for the surface ids). These cells are filled by recon operations, not by send_request: each operation records the families it ran and returns an evidence ID. Close the cell with record_coverage (param `*`) and that evidence ID once the families below are met.

## Fingerprint
- Every web service in the inventory has this cell. Run `discover_content` on its base URL; it needs the content_discovery power.
- AIRT requests a fixed list and counts a hit only when the answer carries the file's own signature.
- File contents are never stored: the evidence keeps status, size, hash and the matched signature.

## Families
- `vcs_metadata` (Source-control metadata): Git, Subversion and Mercurial folders. Read: a HEAD or config file with its signature is a hit and usually means the whole source is recoverable.
- `backup_files` (Backup files): Archive and dump names next to the application. Read: a file with an archive or SQL signature is a hit.
- `config_files` (Configuration files): Environment files, framework configuration and editor leftovers. Read: key=value secrets or connection strings in the signature are a hit; an empty template is a miss.
- `directory_listing` (Directory listing): An index page that lists files, seen in probe_web titles and discover_content results. Read: a listing of uploads or backups is a hit.

## Proof
- validate_finding with the discover_content evidence ID and `expect_regex` for the fact line, for example `content hit /.git/HEAD`. AIRT requests the list again; the random-name baseline is the control and must not match.
- Tags: CWE-538, CWE-548 or CWE-552, OWASP A01:2021 or A05:2021. Each hit also becomes a surface in the matrix.

## Traps
- A site that answers 200 to everything gives no hits by design. Do not report on status alone.
- A file that exists but returns 403 is protected: a note, not a finding.

## Chain ideas
- Secrets in a configuration file: `info_disclosure`, and ask the analyst before using any of them.
- Recovered source: read routes and parameters, then test the application classes on them.

## Safe limits
- Never download a repository, a backup or a dump. The signature is the proof.
- The path list is fixed in the catalog. No wordlists of your own.

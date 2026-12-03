---
name: airt-fw-firebase-supabase
description: Framework pack for Firebase and Supabase backends in AIRT runs. Use when client bundles or source maps hold a Firebase web config with an apiKey and databaseURL, firestore or firebasestorage hostnames, a Supabase project URL with an anon key, rest v1 or auth v1 paths, or rapidly built front ends with a backend as a service.
---

# Firebase and Supabase pack

## Fingerprint
- Firebase: a web config object in bundles or source maps (`apiKey`, `authDomain`, `databaseURL`, `storageBucket`, `projectId`), references to `firebaseio.com`, `firestore.googleapis.com`, `firebasestorage`, `web.app` hosting, identity toolkit calls.
- Supabase: a managed project URL, an anon-key-shaped JWT in bundles or config, `/rest/v1`, `/auth/v1`, `/storage/v1` paths.
- These keys are identifiers meant to be public: the question is what they can reach.

## Exposed endpoints
- Firebase: Realtime Database root JSON (`/.json`), Firestore collections, storage bucket listings, hosting config, `.env` or config JSON, service-account JSON in public paths (a critical find).
- Supabase: tables through `/rest/v1/<table>` (row limit 1), RPC functions under `/rest/v1/rpc/`, signup, storage buckets and objects, PostgREST error hints naming real tables.

## Misconfig classes
- Rules or row-level security that allow anonymous or any-authenticated read or write; anonymous or open sign-up that unlocks permissive rules; tenant fields on your own row that can be edited to cross organizations; RPC functions returning cross-tenant aggregates; buckets that list or accept anonymous uploads; write paths whose reads are scoped (write-gap: compare each write verb with the read scope).
- An empty array can mean row-level security hid everything; a listable bucket with only public assets is not a finding; the API key alone is informational.

## Priority classes
- `access_control_matrix`: anonymous versus signed-in reads and writes per table and per document path.
- `idor` and `mass_assignment`: tenant and owner fields on your own row.
- `info_disclosure`: config, source maps, error hints, exposed service-account keys.
- `file_upload` for storage write; `business_logic` for self-upgrade of plan or balance fields.

## Safe limits
- Read-only with a row limit of one or a count; no bulk export; show field names and counts with values redacted.
- Writes only to rows and objects you created, with a unique marker, read back and removed. Never patch or delete someone else's rows. Signup tests use your own address only where account creation is in scope; no spam signups.
- A service-account key: authenticate and run read-only listings only, then report and stop.

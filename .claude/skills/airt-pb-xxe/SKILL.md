---
name: airt-pb-xxe
description: Test playbook for XXE in AIRT runs. Use for endpoints that accept XML, SOAP, SAML or RSS, JSON endpoints that also take an XML content type, Office or SVG uploads, DOCTYPE handling, external entities and parameter entities.
---

# XML external entity injection

Closes: `xxe`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. 

## Fingerprint
- Requests or responses with `application/xml`, `text/xml`, SOAP envelopes or `.svc`, `.asmx` and WSDL paths; SAML messages; RSS or Atom ingestion; XML-based config import.
- JSON endpoints that might parse XML if the content type is swapped; upload features that parse Office packages (zip of XML parts), SVG or other XML documents.
- Fingerprint the parser first: current defaults in .NET, Nokogiri, Python ElementTree and recent lxml are hardened; older Java, PHP with entity loading, some XSLT processors and firmware parsers are not.

## Families
- `inline_entity_echo` (Inline entity expansion): A harmless internal entity: if the response echoes the expansion, entity processing is on; no echo means pivot. Shapes: a DOCTYPE defining an entity as a short string, referenced in a field that is echoed. Read: the response echoing an internal entity's expansion is a hit; no echo means pivot to the other families; an entity error is a lead.
- `in_band_file_read` (In-band file read): An external entity pointing at a benign local file, reflected in the response. Shapes: an entity to `file:///etc/hostname`; an entity to a Windows `win.ini`. Read: a benign local file's content in the response is a hit; the entity text unexpanded is a miss.
- `content_type_swap` (Content-type swap): A JSON endpoint that also accepts XML. Shapes: the same fields re-sent as XML with an XML content type. Read: XML accepted by a JSON endpoint and processed is a hit; a 415 is a miss.
- `error_based_disclosure` (Error-based): Malformed references whose parser error includes content. Shapes: an entity to a nonexistent path; an entity to a file that fails to parse. Read: a parser error that includes file content is a hit; a generic parse error is a miss.
- `parameter_entity_oob` (Parameter entity, out-of-band): Needs an in-scope listener host: a parameter entity and an external DTD that confirm the parser made a request. Shapes: a DTD fetched from the in-scope listener; a unique token in the path. Read: a request from the parser to your in-scope listener is a hit; none is a miss.
- `entity_ssrf` (Entity as SSRF): The entity fetches an in-scope internal URL; compare with a control for timing and errors. Shapes: an entity to an in-scope internal page; the metadata address only if in scope, one field. Read: an in-scope internal URL fetched by the entity, shown against a control, is a hit; no difference is a miss.
- `document_container` (XML in documents): The XML parts of uploads: SVG, docx, xlsx. Shapes: an SVG with a harmless entity; a document part carrying the entity. Read: an entity processed inside an uploaded SVG, docx or xlsx is a hit; a refused or stripped document is a miss.
- `soap_saml_sibling` (Other XML parsers): After one parser is confirmed (or cleared), check the other XML endpoints on the same stack. Shapes: the SOAP endpoint next to a REST one; the SAML ACS. Read: another XML endpoint on the same stack that processes entities is a hit; a cleared stack is a miss; say which endpoints you checked.

## Proof
- In-band file content in the response (prefer a benign file such as a hostname), or an out-of-band callback that proves the parser made a request, or an in-scope internal response. State what the reached resource held; redact sensitive values.
- Control: the same document without the entity, and a nonexistent file that errors differently.
- Tags: CWE-611, OWASP A05:2021.

## Traps
- A DNS-only callback with no data is low-severity disclosure. A parser that rejects DOCTYPE is safe for this purpose, but only that parser.
- Entity amplification is denial of service, not disclosure: never test it. A browser rendering an SVG is not a server-side parse. A reachable internal host with nothing shown is weak.

## Chain ideas
- Entity fetch to cloud metadata (`ssrf`). XXE in SAML parsing (`saml`). XXE in uploads (`file_upload`). Legacy SOAP endpoints that expose configuration files.

## Safe limits
- Read one benign file or a single-line proof; no keys or credential stores. SSRF probes limited to one metadata and one internal address; no scanning.
- Callbacks only to an in-scope listener you control. No amplification payloads. Do not read other users' uploaded documents.

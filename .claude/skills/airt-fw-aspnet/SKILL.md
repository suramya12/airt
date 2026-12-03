---
name: airt-fw-aspnet
description: Framework pack for ASP.NET WebForms, MVC and IIS hosted apps in AIRT runs. Use when you see X-AspNet-Version, ASP.NET_SessionId or .ASPXAUTH cookies, __VIEWSTATE fields, trace.axd or elmah.axd, WCF svc and ASMX endpoints, Telerik handlers, SharePoint paths or NTLM and Negotiate challenges.
---

# ASP.NET and IIS pack

## Fingerprint
- `Server: Microsoft-IIS`, `X-AspNet-Version`, `X-Powered-By: ASP.NET`; cookies `ASP.NET_SessionId`, `.ASPXAUTH`, `FedAuth`; forms with `__VIEWSTATE`, `__VIEWSTATEGENERATOR`, `__EVENTVALIDATION` (WebForms, not MVC, Razor or Blazor).
- `WWW-Authenticate: NTLM` or `Negotiate` on public hosts; paths under `_layouts`, `_vti_bin` (SharePoint).

## Exposed endpoints
- `/trace.axd`, `/elmah.axd`; `*.svc` with `?wsdl` and `/mex`; `*.asmx` with `?WSDL` and `?disco`; Telerik `Telerik.Web.UI.WebResource.axd`, `ChartImg.axd`, `ScriptResource.axd`; `web.config` backups or a machineKey in exposed files.
- Diagnostic viewers returning live cookies, bearer tokens or connection strings are the severity driver (redact).

## Misconfig classes
- ViewState signed but not encrypted, MAC disabled, or a leaked machineKey; `customErrors` off showing traces and paths; anonymous trace or error-log viewers; WCF or ASMX operations that expose admin functions; request validation covering only some input channels; a Telerik version in a known-vulnerable range (version check only); different errors for existing and nonexisting types in picker-style endpoints.
- An empty `__VIEWSTATEENCRYPTED` without a key is a primitive; differing parser errors prove nothing alone; a machineKey in a repo may differ from the deployed key.

## Priority classes
- `info_disclosure`: viewers, errors, config files, WSDL listings.
- `deserialization`: ViewState protection audit and one benign forged value, never a gadget chain.
- `access_control_matrix`: svc and asmx operations per session.
- `xxe` on SOAP endpoints; `file_upload` on CMS handlers (marker files only).
- `auth_session`: alternate legacy login services without lockout (a few attempts, synthetic names); NTLM challenge disclosure is a single probe per host.

## Safe limits
- A few malformed POSTs only, small bodies, no floods. No uploads to Telerik or other handlers and no test pages written to a target. Gadget chains only on lab or owned copies.
- Read a count from diagnostic viewers, not the whole dump; confirm a connection string exists without using it. No relay or credential guessing against NTLM.

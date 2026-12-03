---
name: airt-pb-sqli
description: Test playbook for SQL injection in AIRT runs. Use for search, filter, sort, report, id lookup and login parameters, JSON fields, database error text, SQL syntax errors, boolean or time differences, ORM order-by parameters and second-order storage.
---

# SQL injection

Closes: `sqli`. Tie every request to its cell: send_request with test_class, test_param (`*` when the cell has no parameter) and test_family set to one of the family ids below. Send a baseline first, keep its evidence ID as the control, and change one thing per request. Screenshot the request and the response text holding the database error (highlight it), and the page showing it.

## Fingerprint
- Any parameter that feeds a lookup: search boxes, filters, sort and order fields, date ranges, ids in paths, tracking and pagination values, login fields, JSON members, headers the app reads.
- Database error text, a 500 on a lone quote, or a response that changes when a quote is balanced (`'` breaks, `''` does not).
- Parameters naming a column or direction (`sort`, `order`, `orderby`, `column`): ORM helpers often pass them through raw.
- Stacks with SQL back ends (PHP, Java, .NET, Node, Python). A MongoDB or Mongoose error points to `airt-pb-nosqli` instead.

## Families
- `error_based` (Error-based): Break the statement syntax and read the database error or the status or length change. Shapes: `'` then `''`; `"` or `\` or `)`; a lone quote inside a JSON string member. Read: database error text or a status or length change that the control lacks is a hit; the same response as the control is a miss; a generic 500 is ambiguous, so confirm with a balanced pair.
- `boolean_blind` (Boolean differential): A true and a false condition give two stable, different responses. Use only on read-only endpoints. Shapes: `' AND '1'='1` vs `' AND '1'='2`; `1 AND 1=1` vs `1 AND 1=2`; `1-0` vs `1-1` for numeric ids. Read: two stable, different responses for true and false conditions are a hit; identical responses are a miss; a flip that also shows in repeats of the control is noise.
- `time_blind` (Time differential): A bounded delay expression on the database side. Three samples at delay 0 and three at 2 seconds, with non-overlapping timings. Shapes: `1 AND SLEEP(2)`; `'||pg_sleep(2)--`; `1; WAITFOR DELAY '0:0:2'` only as a single expression where the stack allows it. Read: non-overlapping timings between the zero-delay and delayed sets are a hit; overlapping sets are a miss; one slow sample is ambiguous.
- `union_enum` (Column count and union read): Find the column count, then read one harmless value (the version string) to prove data access. Shapes: `ORDER BY 1`, `ORDER BY 2` until it errors; `UNION SELECT NULL,NULL` grown to the count; a string-typed column returning version(). Read: a column count and one harmless value read back are a hit; an error at every count is a miss.
- `second_order` (Second-order): Store a quote-bearing marker in one place and watch a different feature that reuses it fail or change. Shapes: a profile name containing a single quote; a saved search term with a quote, then open the report page. Read: a stored quote that breaks or changes a later feature is a hit; no later change is a miss.
- `orm_raw_fragment` (ORM raw fragment and column names): User input reaches a raw fragment, an order-by clause or a nested operator option. Shapes: `sort=id` vs `sort=(SELECT 1)`; `order=name,(CASE WHEN 1=1 THEN 1 ELSE 2 END)`; nested JSON filter keys with operator names. Read: a raw order-by or fragment that changes the result as an expression is a hit; a whitelist error is a miss.

## Proof
- A database error text that the control lacks (`expect_regex` such as `SQL syntax|ORA-\d+|SQLSTATE|unterminated quoted`), or a stable true/false pair, or non-overlapping timing sets. For data, prove with one value only (version string, one count).
- Control: the same request with the normal value, and with the balanced pair.
- Tags: CWE-89, OWASP A03:2021. Typical vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (9.8); `PR:L` when signed in.
- After a login bypass (for example `' OR 1=1--` in a sign-in form): send the bypass request with `session=bypass`, then take `browser_screenshot --run-id <RUN> --path /account --session bypass` of the page it opens as the report figure. Without `session` nothing is kept, so there is no figure.

## Traps
- A 500 or a SQL fragment alone is an error signal, not exploitation: tie it to the parameter with a control.
- One timing sample is noise; a few hundred milliseconds is not blind injection.
- A different body can be a different page. A WAF block page can look like injection.
- NoSQL operator syntax is a different class (`nosqli`). Tool output (sqlmap) is a lead until a manual request reproduces it.
- Never use an always-true OR condition on an endpoint that updates or deletes: it can touch every row.

## Chain ideas
- Extracted user rows feed `idor` and credential tests; a reset-token table read leads to `account_takeover`.
- A database account that can read files or run programs is a primitive: report it, prove only with a benign read.
- Login-path injection to a privileged session (`auth_session`). Error text that leaks paths feeds `path_traversal`.

## Safe limits
- Read-only payloads: no INSERT, UPDATE, DELETE, DROP or stacked writes, no UNION table dumps, no file or program functions.
- Keep delays at 2 to 3 seconds and few in number so a shared database is not stalled. No deep automated scans against production.
- Extract one non-sensitive value; no bulk credential use from extracted data.

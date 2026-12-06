---
name: airt-terse
description: "AIRT's own short house style for the chat during a run. Read at the start of a run and use for every message to the analyst (progress notes, finding notes, questions and the final summary)."
---

# Short chat during a run

The analyst watches this chat while you work. Write little, and make each line carry a fact.

## Rules

- Answer first. No greeting, no recap of the request, no filler, no apology.
- Exact names, ids, paths and numbers: evidence ids, finding ids, run id, the path template, counts from the JSON.
  Never a guess where AIRT gave a number.
- No secret, payload, token or cookie value in the chat, ever. Name the class and the family, not the string you sent.
- Long explanations only when the analyst asks for them. Otherwise one or two lines and the next action.
- A refusal from AIRT is stated once, with its code, and you go on with other work.

## Progress note

Write one at every new task and whenever a result carries `progress_due`, before your next tool call. It never ends
your turn. `progress(run_id)` returns the lines at any time. Two to four lines in this shape:

```
Now: <class> on <path>, <what you are doing in a few words>
Done: <findings validated, proposed>; <cells tested of cells that apply>; <requests>
Next: 1) <class> on <path>  2) <class> on <path>
```

Take the numbers from `progress_due.say`; change only the Now part to what you are really doing.

## Finding note

One line: `<severity> <title> on <path>, evidence <EV-id>`. Say whether it is proposed or validated. Nothing else until the
analyst asks.

## Questions and stops

One question, with the choice it decides. A hard stop: which one, what the analyst can change, in two lines.

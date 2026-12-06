"""2.6.3: a registered secret that is one short word or number (a lab account whose password is a dictionary word)
is a secret only where it stands as a value. A field of the same name, a page title or an HTML attribute is ordinary
text: a request that merely names the field goes out, and output keeps the name. Demo app via workspace(build="b1")."""
import json

import pytest

from airt import redact
from airt.store import Store

from .test_sessions_burp_handoff import FORM, all_text, code, enable, new_run, send

pytestmark = pytest.mark.unit
WORD = "password"                       # stands for an account password that is also an everyday word
LONG = "Zq7-vK2m.Lp9xT4wB"              # stands for a secret no page would print by chance
FULL = "autonomy: {mode: full, max_shell_commands: 5, shell_timeout_s: 60}\n"


@pytest.fixture(autouse=True)
def registry():
    redact.clear()
    redact.register(WORD, LONG, "4711")
    yield
    redact.clear()


@pytest.mark.parametrize("text", [
    f"{WORD}_new=x&{WORD}_conf=x&Change=Change",                # a field named after it
    f"user=a&{WORD}=guess",                                     # the field itself, with another value
    f"/vulnerabilities/{WORD}-reset/?step=1",
    f'<input type="{WORD}" name="{WORD}">',
    f"Change your {WORD} here",
    f'{{"{WORD}": "guess", "id": 47110}}',
    "order=14711&page=2",                                       # the number inside a longer one
])
def test_the_word_as_a_name_or_inside_other_text_is_not_a_secret(text):
    assert not redact.contains(text)
    assert redact.scrub(text) == text and redact.output(text) == (text, 0)


@pytest.mark.parametrize("text", [
    f"user=a&{WORD}={WORD}",
    f"user=a&{WORD}={WORD}&Login=Login",
    f"https://t.example/x?p={WORD}#top",
    f'{{"{WORD}": "{WORD}"}}',
    '{"pin": 4711}',
    WORD,                                                       # a whole header value
    f'Content-Disposition: form-data; name="p"\r\n\r\n{WORD}\r\n--b--',
    f"prefix {LONG} suffix",                                    # a real secret matches anywhere, as before
])
def test_the_word_as_a_value_is_a_secret(text):
    assert redact.contains(text)


def test_output_withholds_the_value_and_keeps_the_name():
    text = f'{WORD}={WORD}&next=/home {{"{WORD}": "{WORD}", "pin": 4711}} token {LONG}'
    clean = redact.scrub(text)
    assert clean == (f'{WORD}={redact.REDACTED}&next=/home {{"{WORD}": "{redact.REDACTED}", '
                     f'"pin": {redact.REDACTED}}} token {redact.REDACTED}')
    shown, count = redact.output(text)
    assert count == 4 and shown.count(WORD) == 2 and LONG not in shown and "4711" not in shown


def test_a_dict_keeps_names_and_withholds_values():
    record = {"params": [{"name": WORD, "location": "body"}], "test_param": WORD, WORD: WORD,
              "typed": {"selector": "#pw", "value": WORD}, "note": f"the {WORD} field reflects input"}
    clean = redact.scrub(record)
    assert clean["params"] == [{"name": WORD, "location": "body"}] and clean["test_param"] == WORD
    assert clean[WORD] == redact.REDACTED and clean["typed"]["value"] == redact.REDACTED
    assert clean["note"] == record["note"]


def test_a_stream_holds_back_a_value_split_across_chunks():
    first, held = redact.stream_part(f"sent user=a&{WORD}={WORD[:4]}")
    second, rest = redact.stream_part(held + f"{WORD[4:]}&ok=1 done")
    assert first == "sent user=a&" + WORD and held == "=" + WORD[:4]
    assert second + rest == f"={redact.REDACTED}&ok=1 done"


def used(ws, run_id) -> int:
    store = Store(ws.data)
    try:
        return store.get_run(run_id)["requests_used"]
    finally:
        store.close()


def test_a_request_that_names_the_field_goes_out_and_one_that_carries_the_value_does_not(workspace):
    ws = workspace(build="b1", demo_idle=300)
    enable(ws, FULL)
    run_id = new_run(ws)
    redact.register(WORD)                                       # start_engagement cleared the registry
    before = used(ws, run_id)
    named = send(run_id, ws.target + "/login", "POST", headers=FORM, body=f"username=user-a&{WORD}=guess",
                 test_class="auth_session", test_param=WORD)
    assert named["status"] in (200, 302, 401, 403) and used(ws, run_id) == before + 1
    assert WORD in json.dumps(named.get("request") or named)    # the field keeps its name in the result
    assert code(lambda: send(run_id, ws.target + "/login", "POST", headers=FORM,
                             body=f"username=user-a&{WORD}={WORD}")) == "secret_in_request"
    assert code(lambda: send(run_id, ws.target + f"/search?q={WORD}")) == "secret_in_request"
    assert used(ws, run_id) == before + 1                       # the refusals sent nothing
    assert f"{WORD}={WORD}" not in all_text(ws)

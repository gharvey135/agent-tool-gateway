import pytest

from gateway.redaction import luhn_valid, redact, redact_text


@pytest.mark.parametrize("text", ["write to a.b+c@example.co.uk now", "JANE@EXAMPLE.COM"])
def test_emails_redacted(text):
    out, n = redact_text(text)
    assert "[REDACTED:email]" in out and "@" not in out and n == 1


@pytest.mark.parametrize("text", ["+1 415 555 0134", "(212) 555-0188", "+44 20 7946 0958", "4155550134"])
def test_phones_redacted(text):
    out, n = redact_text(f"call {text} today")
    assert out == "call [REDACTED:phone] today" and n == 1


@pytest.mark.parametrize("text", ["4111 1111 1111 1111", "4111-1111-1111-1111", "5500000000000004"])
def test_luhn_valid_cards_redacted(text):
    out, n = redact_text(f"card {text}")
    assert out == "card [REDACTED:card]" and n == 1


def test_non_luhn_digit_run_is_not_called_a_card():
    out, _ = redact_text("order 4111111111111112")
    assert "[REDACTED:card]" not in out


@pytest.mark.parametrize("text", ["2027-01-10", "RF-000001", "C1001", "amount 350.00", "room 1204"])
def test_ordinary_values_untouched(text):
    assert redact_text(text) == (text, 0)


def test_nested_structures():
    value = {"a": ["x@y.io", {"b": "tel +1 206 555 0199"}], "n": 5, "ok": True}
    out, n = redact(value)
    assert out == {"a": ["[REDACTED:email]", {"b": "tel [REDACTED:phone]"}], "n": 5, "ok": True}
    assert n == 2


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_obfuscated_email_is_a_known_gap():
    # Documented limitation: spelled-out addresses pass through.
    out, n = redact_text("jane dot doe at example dot com")
    assert n == 0 and out == "jane dot doe at example dot com"

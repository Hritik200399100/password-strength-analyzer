import hashlib
import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

from password_analyzer.analyzer import (
    analyze,
    charset_size,
    entropy_bits,
    format_duration,
    has_sequence,
    load_wordlist,
    matches_wordlist,
)
from password_analyzer.cli import main as cli_main, mask
from password_analyzer.hibp import (
    HIBPError,
    check_pwned,
    parse_range_response,
    sha1_prefix_suffix,
)

WORDLIST = frozenset({"password", "123456", "qwerty", "letmein", "dragon"})


# ---------- analyzer ----------

def test_wordlist_loads():
    assert len(load_wordlist()) > 9000
    assert "password" in load_wordlist()


def test_common_password_is_very_weak():
    result = analyze("password", WORDLIST)
    assert result.is_common
    assert result.rating == "VERY WEAK"
    assert result.score < 30


def test_leet_and_suffix_variation_detected():
    exact, variation = matches_wordlist("P@ssw0rd1", WORDLIST)
    assert not exact and variation
    assert analyze("P@ssw0rd1", WORDLIST).is_common


def test_short_password_feedback():
    result = analyze("Ab1!", WORDLIST)
    assert any("Too short" in tip for tip in result.feedback)


def test_missing_character_types_reported():
    result = analyze("alllowercaseletters", WORDLIST)
    joined = " ".join(result.feedback)
    assert "uppercase" in joined and "numbers" in joined and "symbols" in joined


def test_repeated_characters_penalised():
    plain = analyze("Xk9!mQ2#", WORDLIST)
    repeated = analyze("Xk9!aaaa", WORDLIST)
    assert repeated.entropy_bits < plain.entropy_bits
    assert any("repeated" in tip for tip in repeated.feedback)


@pytest.mark.parametrize("pw", ["abcd1234", "xx1234xx", "Qwerty!!", "zyxw99"])
def test_sequences_detected(pw):
    assert has_sequence(pw)


def test_no_sequence_in_random_string():
    assert not has_sequence("Xk9!mQ2#")


def test_long_random_password_is_strong():
    result = analyze("t7#Kp!9vLq2$Zw8&", WORDLIST)
    assert result.score >= 90
    assert result.rating == "VERY STRONG"
    assert not result.is_common


def test_longer_is_stronger_than_shorter_same_charset():
    assert entropy_bits("aB3$aB3$aB3$") > entropy_bits("aB3$")


def test_charset_size():
    assert charset_size("abc") == 26
    assert charset_size("abcABC") == 52
    assert charset_size("aA1!") == 26 + 26 + 10 + 33
    assert charset_size("") == 0


def test_empty_password_does_not_crash():
    result = analyze("", WORDLIST)
    assert result.score == 0
    assert result.entropy_bits == 0


def test_score_always_within_bounds():
    for pw in ["", "a", "password", "t7#Kp!9vLq2$Zw8&" * 5]:
        assert 0 <= analyze(pw, WORDLIST).score <= 100


@pytest.mark.parametrize(
    "seconds,expected",
    [
        (0.1, "instantly"),
        (1, "1 second"),
        (90, "2 minutes"),
        (7200, "2 hours"),
        (86400 * 3, "3 days"),
        (31_557_600 * 5000, "5,000 years"),
        (31_557_600 * 3e6, "3.0 million years"),
        (31_557_600 * 5e9, "over a billion years"),
    ],
)
def test_format_duration(seconds, expected):
    assert format_duration(seconds) == expected


# ---------- HIBP ----------

def test_sha1_prefix_suffix_matches_hashlib():
    prefix, suffix = sha1_prefix_suffix("password")
    full = hashlib.sha1(b"password").hexdigest().upper()
    assert prefix + suffix == full
    assert len(prefix) == 5


def test_parse_range_response_found_and_missing():
    body = "AAAA:3\r\nBBBB:42\r\nCCCC:0\r\n"
    assert parse_range_response(body, "BBBB") == 42
    assert parse_range_response(body, "DDDD") == 0
    assert parse_range_response(body, "CCCC") == 0  # padding entry


def _fake_response(body: str):
    response = MagicMock()
    response.read.return_value = body.encode()
    response.__enter__.return_value = response
    return response


def test_check_pwned_only_sends_prefix_and_finds_match():
    prefix, suffix = sha1_prefix_suffix("hunter2")
    body = f"0000000000000000000000000000000000A:1\r\n{suffix}:17043\r\n"
    with patch("urllib.request.urlopen", return_value=_fake_response(body)) as mock_open:
        assert check_pwned("hunter2") == 17043
    sent_url = mock_open.call_args[0][0].full_url
    assert sent_url.endswith(prefix)
    assert suffix not in sent_url  # full hash never leaves the machine


def test_check_pwned_network_error_raises_hibp_error():
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
        with pytest.raises(HIBPError):
            check_pwned("anything")


# ---------- CLI ----------

def test_mask_hides_password():
    assert mask("secret") == "s*****"
    assert mask("") == ""


def test_cli_file_mode_json(tmp_path, capsys):
    pw_file = tmp_path / "pw.txt"
    pw_file.write_text("password\nt7#Kp!9vLq2$Zw8&\n\n")
    assert cli_main(["--file", str(pw_file), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) == 2
    assert data[0]["rating"] == "VERY WEAK"
    assert data[1]["rating"] == "VERY STRONG"
    # Passwords are masked in the output, never printed in full.
    assert data[0]["password"] == "p*******"
    assert data[1]["password"] == "t" + "*" * 15
    assert "t7#Kp!9vLq2$Zw8&" not in json.dumps(data)


def test_cli_missing_file_returns_error(capsys):
    assert cli_main(["--file", "/nonexistent/file.txt"]) == 1

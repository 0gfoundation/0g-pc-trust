"""An app-compose.json gets the verdict pcverify gives it in V6.

The app-compose is authenticated by its digest alone (the quote binds sha256 of its
bytes), so the gateway's operator writes it, and two verifiers agree on it only if they
read those bytes the same way. pcverify decodes it with encoding/json into a struct of
three fields (0g-pc-e2ee client/evidence VerifyAppCompose): member names match
case-insensitively, a repeated member is read again, null leaves a field as it was, a
member of the wrong type for name, docker_compose_file or allowed_envs is an error, and
invalid UTF-8 reads as U+FFFD. Then strings.TrimSpace decides whether there is a
docker-compose at all, and MatchCompose compares its bytes with each release's.

Each case below changes one thing in positive-staging-side-b's app-compose. EXPECTED is
pcverify's verdict on it at web.yml's PCVERIFY_REF, in the terms of
checkCodeIdentityArchived: "no docker-compose" and "unreleased" fail the step,
"incomplete" is an app-compose that would not decode, "release <label>" passes.
scripts/appcompose_parity.py re-records it from a checkout: run it after changing a case
or moving PCVERIFY_REF.

Not covered, and only reachable by an app-compose written to tell the two apart: nesting
deeper than Python's parser recurses into (attest/_go.py).
"""

import hashlib
import json

import pytest
from e2ee import MISSING, needs_e2ee

from pc_gateway_verify.dstack.appcompose import Release, match_compose, verify_app_compose

VECTOR = "positive-staging-side-b.json"

OTHER = "services:\n  other:\n    image: example/other\n"
ODD = "services:\n  odd: {}\n"


class Raw(str):
    """JSON text, written as is."""


def enc(v) -> str:
    return v if isinstance(v, Raw) else json.dumps(v)


def text(members) -> str:
    """A JSON object from (name, value) pairs: repeated names stay repeated, and a Raw
    name is written as is."""
    return "{" + ",".join(f"{enc(k)}:{enc(v)}" for k, v in members) + "}"


def vector_app_compose() -> tuple[bytes, bytes]:
    """(the vector's app-compose, its release's docker-compose.release.yml)."""
    from test_vectors import content, load

    v = load(VECTOR)
    [(_, ac)] = v["app_compose"].items()
    [rel] = v["approval"]["releases"]
    return content(ac), content(rel["docker_compose_release_yml"])


def releases(release_yml: bytes) -> list[Release]:
    """The release list every case is compared with, in the order MatchCompose tries it
    (the recorder reads it back sorted by label)."""
    return [
        Release("genuine", release_yml),
        Release("odd-bytes", ODD.replace("{}", "\xff").encode("latin-1")),
        Release("odd-one-fffd", ODD.replace("{}", "�").encode()),
        Release("odd-two-fffd", ODD.replace("{}", "��").encode()),
        Release("other", OTHER.encode()),
    ]


def cases(raw: bytes) -> dict[str, bytes]:
    base = list(json.loads(raw).items())
    dc = dict(base)["docker_compose_file"]
    out: dict[str, bytes] = {"genuine": raw}

    def put(name, members, *, suffix=b"", prefix=b""):
        assert name not in out, name
        out[name] = prefix + text(members).encode() + suffix

    def swap(field, value, key=None):  # the member `field` with another value (and name)
        return [((key or k), value) if k == field else (k, v) for k, v in base]

    def drop(field):
        return [(k, v) for k, v in base if k != field]

    put("reserialized", base)

    # Which names read as docker_compose_file.
    for name, key in {
        "dcf_upper": "DOCKER_COMPOSE_FILE",
        "dcf_mixed_case": "Docker_Compose_File",
        "dcf_long_s": "docker_compoſe_file",
        "dcf_kelvin_sign": "docKer_compose_file",
        "dcf_dotless_i": "docker_compose_fıle",
        "dcf_dotted_capital_i": "docker_compose_fİle",
        "dcf_no_underscores": "dockercomposefile",
        "dcf_hyphens": "docker-compose-file",
        "dcf_camel_case": "dockerComposeFile",
        "dcf_trailing_space": "docker_compose_file ",
        "dcf_escaped_name": Raw('"docker' + chr(92) + 'u005fcompose_file"'),
        "dcf_escaped_upper_name": Raw('"' + chr(92) + 'u0044OCKER_COMPOSE_FILE"'),
    }.items():
        put(name, swap("docker_compose_file", dc, key))

    # A repeated member: the later reading over the earlier.
    put("dcf_twice_other_last", base + [("docker_compose_file", OTHER)])
    put("dcf_twice_genuine_last", [("docker_compose_file", OTHER)] + base)
    put("dcf_case_variant_last", base + [("DOCKER_COMPOSE_FILE", OTHER)])
    put("dcf_case_variant_first", [("Docker_compose_file", OTHER)] + base)
    put("dcf_null_last", base + [("docker_compose_file", None)])
    put("dcf_null_first", [("docker_compose_file", None)] + base)
    put("dcf_number_then_genuine", [("docker_compose_file", 1)] + base)
    put("dcf_genuine_then_number", base + [("docker_compose_file", 1)])
    put("dcf_genuine_then_case_variant_array", base + [("Docker_Compose_File", [OTHER])])

    # No docker-compose, as strings.TrimSpace sees it.
    put("dcf_null", swap("docker_compose_file", None))
    put("dcf_absent", drop("docker_compose_file"))
    put("dcf_empty", swap("docker_compose_file", ""))
    put("dcf_ascii_space", swap("docker_compose_file", " \t\n\v\f\r"))
    put("dcf_unicode_space", swap("docker_compose_file", "\x85\xa0       　"))
    put("dcf_information_separators", swap("docker_compose_file", "\x1c\x1d\x1e\x1f"))
    put("dcf_zero_width_space", swap("docker_compose_file", "​"))
    put("dcf_mongolian_vowel_separator", swap("docker_compose_file", "᠎"))
    put("dcf_byte_order_mark", swap("docker_compose_file", "﻿"))
    put("dcf_escaped_nul", swap("docker_compose_file", "\x00"))
    put("dcf_next_line", swap("docker_compose_file", "\x85"))

    # The comparison with a release.
    put("dcf_other_release", swap("docker_compose_file", OTHER))
    put("dcf_unreleased", swap("docker_compose_file", OTHER + "  # changed\n"))
    put("dcf_crlf", swap("docker_compose_file", dc.replace("\n", "\r\n")))
    put("dcf_no_final_newline", swap("docker_compose_file", dc.rstrip("\n")))
    put("dcf_two_final_newlines", swap("docker_compose_file", dc + "\n"))
    put("dcf_leading_space", swap("docker_compose_file", " " + dc))
    put("dcf_lone_cr", swap("docker_compose_file", dc.replace("\n", "\r")))
    put("dcf_fffd", swap("docker_compose_file", ODD.replace("{}", "�")))
    put("dcf_lone_surrogate_escape", swap("docker_compose_file", ODD.replace("{}", "\ud800")))
    put("dcf_surrogate_pair_escape", swap("docker_compose_file", ODD.replace("{}", "\U0001f600")))

    # The wrong type for docker_compose_file.
    for name, v in {"dcf_number": 1, "dcf_true": True, "dcf_array": [dc], "dcf_object": {"a": dc},
                    "dcf_empty_array": [], "dcf_float": Raw("1.5")}.items():
        put(name, swap("docker_compose_file", v))

    # name: a string or null.
    for name, v in {"name_string": "gateway", "name_null": None, "name_number": 1, "name_false": False,
                    "name_array": ["gateway"], "name_object": {}, "name_empty_array": []}.items():
        put(name, swap("name", v))
    put("name_upper_number", swap("name", 1, "NAME"))
    put("name_absent", drop("name"))
    put("name_twice_number_last", base + [("Name", 7)])

    # allowed_envs: an array of strings or null, elements strings or null.
    envs = dict(base)["allowed_envs"]
    for name, v in {"envs_null": None, "envs_empty": [], "envs_null_element": envs + [None],
                    "envs_string": "DOMAIN", "envs_number_element": envs + [1], "envs_object": {"DOMAIN": "x"},
                    "envs_nested_array": [envs], "envs_bool_element": [True], "envs_number": 0}.items():
        put(name, swap("allowed_envs", v))
    put("envs_upper_string", swap("allowed_envs", "DOMAIN", "ALLOWED_ENVS"))
    put("envs_absent", drop("allowed_envs"))
    put("envs_twice_string_last", base + [("Allowed_Envs", "DOMAIN")])
    put("envs_twice_longer_then_shorter", base + [("allowed_envs", ["A"])])

    # Members it does not read, whatever they hold.
    put("unknown_any_types", base + [("extra", {"a": [1, 2.5, None, True, {"b": "c"}]})])
    put("unknown_known_name_wrong_type", swap("features", 7))
    put("unknown_huge_number", base + [("extra", Raw("1e999"))])
    put("unknown_long_integer", base + [("extra", Raw("1" * 400))])
    put("unknown_negative_zero", base + [("extra", Raw("-0"))])
    put("unknown_nan", base + [("extra", Raw("NaN"))])
    put("unknown_infinity", base + [("extra", Raw("-Infinity"))])
    put("unknown_leading_zero", base + [("extra", Raw("01"))])
    put("unknown_deep", base + [("extra", Raw("[" * 200 + "]" * 200))])

    # The document around the members.
    out["top_null"] = b"null"
    out["top_empty_object"] = b"{}"
    out["top_array"] = b"[]"
    out["top_string"] = b'"x"'
    out["top_number"] = b"1"
    out["top_true"] = b"true"
    out["empty_input"] = b""
    out["only_whitespace"] = b" \n"
    put("trailing_whitespace", base, suffix=b" \t\r\n")
    put("leading_whitespace", base, prefix=b"\n\t ")
    put("trailing_data", base, suffix=b" {}")
    put("trailing_nul", base, suffix=b"\x00")
    put("byte_order_mark", base, prefix=b"\xef\xbb\xbf")
    put("form_feed_before", base, prefix=b"\x0c")
    out["trailing_comma"] = text(base)[:-1].encode() + b",}"
    out["single_quoted_name"] = b"{'docker_compose_file':" + json.dumps(dc).encode() + b"}"
    out["control_char_in_string"] = text(swap("docker_compose_file", Raw('"a\x01b"'))).encode()
    out["comment"] = b"/* c */" + text(base).encode()

    # Bytes that are not UTF-8.
    def raw_member(field, value: bytes):  # docker_compose_file (or another member) with raw bytes in it
        marker = "@@MARK@@"
        return text(swap(field, marker) if field in dict(base) else base + [(field, marker)]).encode().replace(
            marker.encode(), value)

    for name, b in {
        "utf8_invalid_byte": b"\xff",
        "utf8_lone_continuation": b"\x80",
        "utf8_truncated_two_of_three": b"\xe2\x82",
        "utf8_truncated_three_of_four": b"\xf0\x9f\x98",
        "utf8_overlong_slash": b"\xc0\xaf",
        "utf8_encoded_surrogate": b"\xed\xa0\x80",
        "utf8_above_max": b"\xf4\x90\x80\x80",
        "utf8_bad_second_byte": b"\xe2\x28\xa1",
    }.items():
        out["dcf_" + name] = raw_member("docker_compose_file", json.dumps(ODD.replace("{}", "@"))[1:-1].encode().replace(b"@", b))
    out["unknown_utf8_invalid"] = raw_member("extra", b"\xff")
    out["name_utf8_invalid"] = raw_member("name", b"\xff")
    marker = text(base + [("@@KEY@@", OTHER)]).encode()
    out["key_utf8_invalid"] = marker.replace(b"@@KEY@@", b"docker_compose_file\xff")
    out["key_utf8_invalid_alone"] = marker.replace(b"@@KEY@@", b"\xff")
    out["outside_string_invalid_utf8"] = text(base).encode()[:-1] + b"\xff}"
    return out


EXPECTED = {
    'byte_order_mark': 'incomplete',
    'comment': 'incomplete',
    'control_char_in_string': 'incomplete',
    'dcf_absent': 'no docker-compose',
    'dcf_array': 'incomplete',
    'dcf_ascii_space': 'no docker-compose',
    'dcf_byte_order_mark': 'unreleased',
    'dcf_camel_case': 'no docker-compose',
    'dcf_case_variant_first': 'release genuine',
    'dcf_case_variant_last': 'release other',
    'dcf_crlf': 'release genuine',
    'dcf_dotless_i': 'no docker-compose',
    'dcf_dotted_capital_i': 'no docker-compose',
    'dcf_empty': 'no docker-compose',
    'dcf_empty_array': 'incomplete',
    'dcf_escaped_name': 'release genuine',
    'dcf_escaped_nul': 'unreleased',
    'dcf_escaped_upper_name': 'release genuine',
    'dcf_fffd': 'release odd-one-fffd',
    'dcf_float': 'incomplete',
    'dcf_genuine_then_case_variant_array': 'incomplete',
    'dcf_genuine_then_number': 'incomplete',
    'dcf_hyphens': 'no docker-compose',
    'dcf_information_separators': 'unreleased',
    'dcf_kelvin_sign': 'release genuine',
    'dcf_leading_space': 'unreleased',
    'dcf_lone_cr': 'unreleased',
    'dcf_lone_surrogate_escape': 'release odd-one-fffd',
    'dcf_long_s': 'release genuine',
    'dcf_mixed_case': 'release genuine',
    'dcf_mongolian_vowel_separator': 'unreleased',
    'dcf_next_line': 'no docker-compose',
    'dcf_no_final_newline': 'release genuine',
    'dcf_no_underscores': 'no docker-compose',
    'dcf_null': 'no docker-compose',
    'dcf_null_first': 'release genuine',
    'dcf_null_last': 'release genuine',
    'dcf_number': 'incomplete',
    'dcf_number_then_genuine': 'incomplete',
    'dcf_object': 'incomplete',
    'dcf_other_release': 'release other',
    'dcf_surrogate_pair_escape': 'unreleased',
    'dcf_trailing_space': 'no docker-compose',
    'dcf_true': 'incomplete',
    'dcf_twice_genuine_last': 'release genuine',
    'dcf_twice_other_last': 'release other',
    'dcf_two_final_newlines': 'unreleased',
    'dcf_unicode_space': 'no docker-compose',
    'dcf_unreleased': 'unreleased',
    'dcf_upper': 'release genuine',
    'dcf_utf8_above_max': 'unreleased',
    'dcf_utf8_bad_second_byte': 'unreleased',
    'dcf_utf8_encoded_surrogate': 'unreleased',
    'dcf_utf8_invalid_byte': 'release odd-one-fffd',
    'dcf_utf8_lone_continuation': 'release odd-one-fffd',
    'dcf_utf8_overlong_slash': 'release odd-two-fffd',
    'dcf_utf8_truncated_three_of_four': 'unreleased',
    'dcf_utf8_truncated_two_of_three': 'release odd-two-fffd',
    'dcf_zero_width_space': 'unreleased',
    'empty_input': 'incomplete',
    'envs_absent': 'release genuine',
    'envs_bool_element': 'incomplete',
    'envs_empty': 'release genuine',
    'envs_nested_array': 'incomplete',
    'envs_null': 'release genuine',
    'envs_null_element': 'release genuine',
    'envs_number': 'incomplete',
    'envs_number_element': 'incomplete',
    'envs_object': 'incomplete',
    'envs_string': 'incomplete',
    'envs_twice_longer_then_shorter': 'release genuine',
    'envs_twice_string_last': 'incomplete',
    'envs_upper_string': 'incomplete',
    'form_feed_before': 'incomplete',
    'genuine': 'release genuine',
    'key_utf8_invalid': 'release genuine',
    'key_utf8_invalid_alone': 'release genuine',
    'leading_whitespace': 'release genuine',
    'name_absent': 'release genuine',
    'name_array': 'incomplete',
    'name_empty_array': 'incomplete',
    'name_false': 'incomplete',
    'name_null': 'release genuine',
    'name_number': 'incomplete',
    'name_object': 'incomplete',
    'name_string': 'release genuine',
    'name_twice_number_last': 'incomplete',
    'name_upper_number': 'incomplete',
    'name_utf8_invalid': 'release genuine',
    'only_whitespace': 'incomplete',
    'outside_string_invalid_utf8': 'incomplete',
    'reserialized': 'release genuine',
    'single_quoted_name': 'incomplete',
    'top_array': 'incomplete',
    'top_empty_object': 'no docker-compose',
    'top_null': 'no docker-compose',
    'top_number': 'incomplete',
    'top_string': 'incomplete',
    'top_true': 'incomplete',
    'trailing_comma': 'incomplete',
    'trailing_data': 'incomplete',
    'trailing_nul': 'incomplete',
    'trailing_whitespace': 'release genuine',
    'unknown_any_types': 'release genuine',
    'unknown_deep': 'release genuine',
    'unknown_huge_number': 'release genuine',
    'unknown_infinity': 'incomplete',
    'unknown_known_name_wrong_type': 'release genuine',
    'unknown_leading_zero': 'incomplete',
    'unknown_long_integer': 'release genuine',
    'unknown_nan': 'incomplete',
    'unknown_negative_zero': 'release genuine',
    'unknown_utf8_invalid': 'release genuine',
}

# Where this verifier does not follow pcverify, on purpose: (pcverify, here, why).
DIVERGES: dict[str, tuple[str, str, str]] = {}


def verdict(raw: bytes, release_yml: bytes) -> str:
    """record.py's V6 on raw, the registry having no say and the compose hash its own."""
    ac = verify_app_compose(raw, hashlib.sha256(raw).digest())
    if ac.no_docker_compose:
        return "no docker-compose"
    if ac.error:
        return "incomplete"
    label = match_compose(ac.docker_compose_file, releases(release_yml))
    return f"release {label}" if label else "unreleased"


@pytest.fixture(scope="module")
def vector():
    return vector_app_compose()


@needs_e2ee
def test_every_case_has_a_recorded_verdict(vector):
    raw, _ = vector
    assert sorted(cases(raw)) == sorted(EXPECTED)


@needs_e2ee
@pytest.mark.parametrize("name", sorted(EXPECTED) if not MISSING else [])
def test_app_compose_verdict(vector, name):
    raw, release_yml = vector
    got = verdict(cases(raw)[name], release_yml)
    want = DIVERGES[name][1] if name in DIVERGES else EXPECTED[name]
    assert got == want, f"{name}: pcverify says {EXPECTED[name]}"

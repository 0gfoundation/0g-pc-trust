"""Keccak-256 against digests @noble/hashes (sdk/node) gives, across block boundaries."""

import pytest

from pc_gateway_verify.attest.keccak import keccak256
from pc_gateway_verify.attest.registry import SEL_GET_RECORD, SEL_UNKNOWN_RECORD


@pytest.mark.parametrize(
    "n,want",
    [
        (0, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        (1, "3ac225168df54212a25c1c01fd35bebfea408fdac2e31ddd6f80a4bbf9a5f1cb"),
        (135, "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446"),
        (136, "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e"),
        (137, "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39"),
        (272, "cf7fcd4f705ee749930d19ca84561a9bf62516bd90a471545fa2f49fdc7e63c8"),
        (300, "5b7e0e47a96f32a88b4f14ca177982790807c40e1a105742ba0fc1babe1ef826"),
    ],
)
def test_keccak256(n, want):
    assert keccak256(b"a" * n).hex() == want


def test_keccak256_is_not_sha3():
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


def test_selectors():
    assert SEL_GET_RECORD.hex() == "213681cd"
    assert SEL_UNKNOWN_RECORD.hex() == "b21a3f05"

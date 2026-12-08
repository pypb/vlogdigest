# Copyright 2026 The vlogdigest Authors
# SPDX-License-Identifier: Apache-2.0
"""Message normalization into patterns."""

from vlogdigest.normalize import normalize


def test_numbers_and_ids() -> None:
    """Hex ids, UUIDs and numbers become <N>."""
    assert normalize('Interface "vethc0a7553" not found.') == 'Interface "veth<N>" not found.'
    assert normalize("req 3f2b1c9e-1d2a-4b5c-8d9e-0a1b2c3d4e5f done") == "req <N> done"
    assert normalize("took 123ms from 10.0.0.1") == "took <N>ms from <N>.<N>.<N>.<N>"


def test_words_survive() -> None:
    """Words that happen to be hex but contain no digit are kept."""
    assert normalize("decade facade") == "decade facade"


def test_ansi_and_whitespace() -> None:
    """Colour codes go and whitespace is collapsed."""
    assert normalize("\x1b[31mERR\x1b[0m   boom\n") == "ERR boom"


def test_truncation() -> None:
    """Long messages are cut with an ellipsis."""
    out = normalize("x" * 500, max_len=50)
    assert len(out) == 50
    assert out.endswith("…")


def test_collapsed_ansi_and_control_chars() -> None:
    """Colour codes after collapse_nums, bare ones and other control characters go."""
    assert normalize("\x1b[<N>;<N>mERR\x1b[<N>m boom") == "ERR boom"
    assert normalize("[<N>merror[<N>m: z<N>m: failed") == "error: z<N>m: failed"
    assert normalize("a\x07b\x00c") == "a b c"
    assert normalize("list [1, 2] kept") == "list [<N>, <N>] kept"


def test_leading_timestamps() -> None:
    """A date and time at the start of the line is dropped."""
    assert (
        normalize("\x1b[<N>m2026-12-07 10:11:12.123+01:00 ERROR (MainThread) boom")
        == "ERROR (MainThread) boom"
    )
    assert normalize("[2026-12-07 10:11:12] error: x") == "error: x"
    assert normalize("2026/12/07 10:11:12 mailer.go:1 [E] x") == "mailer.go:<N> [E] x"
    assert normalize("retry at 2026-12-07 10:11:12") == "retry at <N>-<N>-<N> <N>:<N>:<N>"

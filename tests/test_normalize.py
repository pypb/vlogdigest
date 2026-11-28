from vlogdigest.normalize import normalize


def test_numbers_and_ids():
    assert normalize('Interface "vethc0a7553" not found.') == 'Interface "veth<N>" not found.'
    assert normalize("req 3f2b1c9e-1d2a-4b5c-8d9e-0a1b2c3d4e5f done") == "req <N> done"
    assert normalize("took 123ms from 10.0.0.1") == "took <N>ms from <N>.<N>.<N>.<N>"


def test_words_survive():
    assert normalize("decade facade") == "decade facade"


def test_ansi_and_whitespace():
    assert normalize("\x1b[31mERR\x1b[0m   boom\n") == "ERR boom"


def test_truncation():
    out = normalize("x" * 500, max_len=50)
    assert len(out) == 50 and out.endswith("…")

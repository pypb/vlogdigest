from vlogdigest.vlogs import stats_query, time_filter


def test_time_filter():
    assert time_filter(86400) == "_time:1d"
    assert time_filter(86400, 172800) == "_time:1d offset 2d"


def test_stats_query():
    q = stats_query(86400, 0, "a or b", ["hostname", "unit"], "| extract x", 100)
    assert q == (
        "_time:1d (a or b) | extract x | stats by (hostname, unit) count() n"
        " | sort by (n desc) | limit 100"
    )
    assert stats_query(3600, 0, "", [], "", 0) == "_time:1h (*) | stats count() n"

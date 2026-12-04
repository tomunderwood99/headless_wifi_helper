import pytest

import wifi_configurator as wc


@pytest.mark.parametrize(
    "has_saved, expected",
    [
        (False, wc.INITIAL_WIFI_CLIENT_WAIT_SECONDS),
        (True, wc.SAVED_PROFILE_WAIT_SECONDS),
    ],
)
def test_choose_wait_seconds(has_saved, expected):
    assert wc.choose_wait_seconds(has_saved) == expected


def test_defaults():
    assert wc.INITIAL_WIFI_CLIENT_WAIT_SECONDS == 30
    assert wc.SAVED_PROFILE_WAIT_SECONDS == 180
    assert wc.PORTAL_RETRY_INTERVAL_SECONDS == 120
    assert wc.PORTAL_RETRY_CONNECT_SECONDS == 30
    assert wc.choose_wait_seconds(False) < wc.choose_wait_seconds(True)

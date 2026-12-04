import subprocess
from types import SimpleNamespace

import pytest

from network import connectivity


def _cp(stdout=""):
    return SimpleNamespace(stdout=stdout, stderr="", returncode=0)


class FakeNmcli:
    """Stand-in for connectivity._run_nmcli that records every call."""

    def __init__(self, listing="", modes=None, fail=None, up_results=None, station=None):
        self.listing = listing
        self.modes = modes or {}
        self.fail = fail  # exception instance raised on every call, or None
        self.up_results = up_results or {}  # name -> bool
        self.calls = []

    def __call__(self, args, timeout=30):
        self.calls.append(list(args))
        if self.fail is not None:
            raise self.fail
        if args[:2] == ["-t", "-f"] and args[2] == "NAME,TYPE,AUTOCONNECT-PRIORITY":
            return _cp(self.listing)
        if "802-11-wireless.mode" in args:
            return _cp(self.modes.get(args[-1], "infrastructure") + "\n")
        if "connection" in args and "up" in args:
            name = args[args.index("id") + 1]
            if self.up_results.get(name, False):
                return _cp()
            raise subprocess.CalledProcessError(4, ["nmcli"], stderr="nope")
        return _cp()

    def verbs(self):
        return [c for c in self.calls]


LISTING = "\n".join(
    [
        "Home\\:5G:802-11-wireless:100",
        "Hotspot:802-11-wireless:0",
        "wifi-portal-abc:802-11-wireless:50",
        "Pi Imager:802-11-wireless:0",
        "ApProfile:802-11-wireless:10",
        "eth0:802-3-ethernet:0",
        "lo:loopback:0",
    ]
)


def test_list_saved_profiles_filters_and_sorts(monkeypatch):
    fake = FakeNmcli(listing=LISTING, modes={"ApProfile": "ap"})
    monkeypatch.setattr(connectivity, "_run_nmcli", fake)
    profiles = connectivity.list_saved_wifi_profiles()
    assert [p.name for p in profiles] == ["Home:5G", "wifi-portal-abc", "Pi Imager"]
    assert [p.priority for p in profiles] == [100, 50, 0]
    assert connectivity.has_saved_wifi_profiles() is True


def test_list_saved_profiles_empty_listing(monkeypatch):
    monkeypatch.setattr(connectivity, "_run_nmcli", FakeNmcli(listing="eth0:802-3-ethernet:0"))
    assert connectivity.list_saved_wifi_profiles() == []
    assert connectivity.has_saved_wifi_profiles() is False


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.CalledProcessError(1, ["nmcli"]),
        subprocess.TimeoutExpired(["nmcli"], 1),
        FileNotFoundError("nmcli"),
    ],
)
def test_list_saved_profiles_nmcli_failure(monkeypatch, exc):
    monkeypatch.setattr(connectivity, "_run_nmcli", FakeNmcli(fail=exc))
    assert connectivity.list_saved_wifi_profiles() == []


def _no_sleep(monkeypatch):
    monkeypatch.setattr(connectivity.time, "sleep", lambda *_: None)


def test_try_connect_first_fails_second_succeeds(monkeypatch):
    _no_sleep(monkeypatch)
    fake = FakeNmcli(
        listing="A:802-11-wireless:100\nB:802-11-wireless:50\nC:802-11-wireless:10",
        up_results={"B": True},
    )
    monkeypatch.setattr(connectivity, "_run_nmcli", fake)
    monkeypatch.setattr(connectivity, "wifi_station_connected", lambda interface="wlan0": True)

    assert connectivity.try_connect_saved_profiles(scan_settle_seconds=0) is True

    ups = [c[c.index("id") + 1] for c in fake.calls if "up" in c and "connection" in c]
    assert ups == ["A", "B"]  # stopped at first success; C never tried
    assert ["device", "set", "wlan0", "autoconnect", "yes"] in fake.calls
    assert ["device", "wifi", "rescan", "ifname", "wlan0"] in fake.calls


def test_try_connect_all_fail(monkeypatch):
    _no_sleep(monkeypatch)
    fake = FakeNmcli(listing="A:802-11-wireless:100\nB:802-11-wireless:50")
    monkeypatch.setattr(connectivity, "_run_nmcli", fake)
    monkeypatch.setattr(connectivity, "wifi_station_connected", lambda interface="wlan0": False)
    assert connectivity.try_connect_saved_profiles(scan_settle_seconds=0) is False


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.CalledProcessError(1, ["nmcli"]),
        subprocess.TimeoutExpired(["nmcli"], 1),
        FileNotFoundError("nmcli"),
    ],
)
def test_try_connect_never_raises(monkeypatch, exc):
    _no_sleep(monkeypatch)
    monkeypatch.setattr(connectivity, "_run_nmcli", FakeNmcli(fail=exc))
    assert connectivity.try_connect_saved_profiles(scan_settle_seconds=0) is False


def test_try_connect_never_deletes_or_modifies(monkeypatch):
    _no_sleep(monkeypatch)
    fake = FakeNmcli(
        listing="A:802-11-wireless:100\nB:802-11-wireless:50", up_results={"A": False}
    )
    monkeypatch.setattr(connectivity, "_run_nmcli", fake)
    monkeypatch.setattr(connectivity, "wifi_station_connected", lambda interface="wlan0": False)
    connectivity.try_connect_saved_profiles(scan_settle_seconds=0)
    for call in fake.calls:
        assert "delete" not in call
        assert "modify" not in call


def test_try_connect_budget_repeats_passes(monkeypatch):
    clock = {"t": 0.0}
    monkeypatch.setattr(connectivity.time, "monotonic", lambda: clock["t"])
    monkeypatch.setattr(connectivity.time, "sleep", lambda s: clock.__setitem__("t", clock["t"] + s))
    fake = FakeNmcli(listing="A:802-11-wireless:100")
    monkeypatch.setattr(connectivity, "_run_nmcli", fake)
    monkeypatch.setattr(connectivity, "wifi_station_connected", lambda interface="wlan0": False)

    orig_call = fake.__call__

    def ticking(args, timeout=30):
        clock["t"] += 3  # each nmcli call costs 3 virtual seconds
        return orig_call(args, timeout)

    monkeypatch.setattr(connectivity, "_run_nmcli", ticking)
    assert connectivity.try_connect_saved_profiles(budget_seconds=60) is False
    ups = [c for c in fake.calls if "up" in c and "connection" in c]
    assert len(ups) > 1  # several passes within the budget
    assert clock["t"] <= 60 + 10  # and it stopped around the budget


def test_enable_autoconnect_ignores_errors(monkeypatch):
    monkeypatch.setattr(connectivity, "_run_nmcli", FakeNmcli(fail=FileNotFoundError("nmcli")))
    connectivity.enable_autoconnect()  # must not raise


def test_fix_autoconnect_retries_only_modifies_that_property(monkeypatch):
    class Fake(FakeNmcli):
        def __call__(self, args, timeout=30):
            if "-g" in args:
                self.calls.append(list(args))
                return _cp({"A": "-1", "B": "0"}[args[-1]] + "\n")
            return super().__call__(args, timeout)

    fake = Fake(listing="A:802-11-wireless:100\nB:802-11-wireless:50")
    monkeypatch.setattr(connectivity, "_run_nmcli", fake)
    connectivity.fix_autoconnect_retries()
    modifies = [c for c in fake.calls if "modify" in c]
    assert modifies == [["connection", "modify", "A", "connection.autoconnect-retries", "0"]]


def test_save_profile_args(monkeypatch):
    seen = {}
    monkeypatch.setattr(
        connectivity.subprocess, "run", lambda *a, **k: _cp()
    )

    def fake_nmcli(args, timeout=30):
        seen["args"] = list(args)
        return _cp("ok")

    monkeypatch.setattr(connectivity, "_run_nmcli", fake_nmcli)
    ok, _ = connectivity.save_wifi_profile_for_reboot("My Home", "supersecret")
    assert ok
    args = seen["args"]

    def val(key):
        return args[args.index(key) + 1]

    assert val("connection.autoconnect-retries") == "0"
    assert val("connection.autoconnect") == "yes"
    assert val("connection.autoconnect-priority") == "100"
    con_name = val("con-name")
    assert con_name == connectivity.portal_wifi_connection_id("My Home")
    assert con_name.startswith("wifi-portal-")
    suffix = con_name[len("wifi-portal-"):]
    assert len(suffix) == 24 and all(c in "0123456789abcdef" for c in suffix)

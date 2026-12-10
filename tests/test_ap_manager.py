import subprocess
from types import SimpleNamespace

import pytest

from network import ap_manager


def _cp(stdout="", returncode=0):
    return SimpleNamespace(stdout=stdout, stderr="", returncode=returncode)


IW_TWO_CLIENTS = """\
Station aa:bb:cc:dd:ee:01 (on wlan0)
\tinactive time:\t100 ms
Station aa:bb:cc:dd:ee:02 (on wlan0)
\tinactive time:\t200 ms
"""


def test_ap_has_clients_true(monkeypatch):
    monkeypatch.setattr(ap_manager.shutil, "which", lambda name: "/usr/sbin/iw")
    monkeypatch.setattr(ap_manager, "_run", lambda *a, **k: _cp(IW_TWO_CLIENTS))
    assert ap_manager.ap_has_clients() is True


def test_ap_has_clients_none(monkeypatch):
    monkeypatch.setattr(ap_manager.shutil, "which", lambda name: "/usr/sbin/iw")
    monkeypatch.setattr(ap_manager, "_run", lambda *a, **k: _cp(""))
    assert ap_manager.ap_has_clients() is False


def test_ap_has_clients_iw_missing_fails_safe(monkeypatch):
    monkeypatch.setattr(ap_manager.shutil, "which", lambda name: None)
    assert ap_manager.ap_has_clients() is True


@pytest.mark.parametrize(
    "exc",
    [subprocess.CalledProcessError(1, ["iw"]), subprocess.TimeoutExpired(["iw"], 1), FileNotFoundError()],
)
def test_ap_has_clients_iw_error_fails_safe(monkeypatch, exc):
    monkeypatch.setattr(ap_manager.shutil, "which", lambda name: "/usr/sbin/iw")

    def boom(*a, **k):
        raise exc

    monkeypatch.setattr(ap_manager, "_run", boom)
    assert ap_manager.ap_has_clients() is True


def test_teardown_reenables_autoconnect_and_is_idempotent(monkeypatch):
    calls = []

    def fake_run(cmd, check=True, timeout=30):
        calls.append(list(cmd))
        return _cp()

    monkeypatch.setattr(ap_manager, "_run", fake_run)
    nmcli_calls = []
    monkeypatch.setattr(
        ap_manager.connectivity,
        "_run_nmcli",
        lambda args, timeout=30: nmcli_calls.append(list(args)) or _cp(),
    )

    state = ap_manager.APState(hotspot_active=True)
    ap_manager.teardown_ap(state)
    assert ["device", "set", "wlan0", "autoconnect", "yes"] in nmcli_calls
    assert ["nmcli", "connection", "delete", ap_manager.HOTSPOT_CONNECTION_NAME] in calls
    assert state.hotspot_active is False

    calls.clear()
    nmcli_calls.clear()
    ap_manager.teardown_ap(state)  # second call is a no-op
    assert calls == []
    assert nmcli_calls == []


def test_port80_redirect_not_duplicated(monkeypatch):
    monkeypatch.setattr(ap_manager.shutil, "which", lambda name: "/sbin/iptables")
    seen = []

    def fake_run(cmd, check=True, timeout=30):
        seen.append(cmd)
        # -C succeeds => rule already present
        return _cp(returncode=0)

    monkeypatch.setattr(ap_manager, "_run", fake_run)
    state = ap_manager.APState()
    ap_manager._enable_port80_redirect(state)
    assert not any("-A" in c for c in seen)
    assert state.iptables_rule_active is True


def test_port80_redirect_added_when_absent(monkeypatch):
    monkeypatch.setattr(ap_manager.shutil, "which", lambda name: "/sbin/iptables")
    seen = []

    def fake_run(cmd, check=True, timeout=30):
        seen.append(cmd)
        return _cp(returncode=1 if "-C" in cmd else 0)

    monkeypatch.setattr(ap_manager, "_run", fake_run)
    state = ap_manager.APState()
    ap_manager._enable_port80_redirect(state)
    assert any("-A" in c for c in seen)
    assert state.iptables_rule_active is True


def test_start_hotspot_disables_pmf_to_avoid_sae(monkeypatch):
    calls = []

    def fake_run(cmd, check=True, timeout=30):
        calls.append(list(cmd))
        return _cp()

    monkeypatch.setattr(ap_manager, "_run", fake_run)
    monkeypatch.setattr(ap_manager, "_prepare_interface_for_hotspot", lambda iface: None)
    monkeypatch.setattr(
        ap_manager.subprocess, "run", lambda *a, **k: SimpleNamespace(stdout="", stderr="", returncode=0)
    )

    ap_manager._start_hotspot("PiWifiSetup", "password1234", "wlan0")

    modify = next(c for c in calls if c[:3] == ["nmcli", "connection", "modify"])
    assert "802-11-wireless-security.pmf" in modify
    assert modify[modify.index("802-11-wireless-security.pmf") + 1] == "disable"
    # The profile must be re-activated after the modify for it to take effect.
    assert calls.index(["nmcli", "connection", "up", ap_manager.HOTSPOT_CONNECTION_NAME]) > calls.index(modify)

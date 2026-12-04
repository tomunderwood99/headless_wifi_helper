"""WiFi connectivity helpers built on top of NetworkManager (nmcli).

These functions wrap nmcli commands so the orchestrator and Flask portal can
check WiFi state, scan for nearby networks, attempt to connect with provided
credentials, and poll until a connection is confirmed.
"""

from __future__ import annotations

import hashlib
import logging
import subprocess
import time
from dataclasses import dataclass
from typing import List, Optional

logger = logging.getLogger(__name__)

# Portal-created Wi-Fi profiles use ids ``wifi-portal-<hash>`` so every saved
# SSID gets its own NM connection (travel / multiple sites). The hash is
# derived from the UTF-8 SSID so ids stay stable and safe for ``nmcli``.
# Re-saving the same SSID replaces only that profile (password / settings update).
PORTAL_WIFI_PROFILE_PREFIX = "wifi-portal-"

# Older installs used a single fixed id; remove it opportunistically so users
# are not stuck with only one slot after upgrading.
LEGACY_PORTAL_WIFI_CON_NAME = "wifi-configurator-user"


def portal_wifi_connection_id(ssid: str) -> str:
    """Return the NetworkManager connection id used for this SSID."""
    digest = hashlib.sha256(ssid.encode("utf-8")).hexdigest()[:24]
    return f"{PORTAL_WIFI_PROFILE_PREFIX}{digest}"

# How long to give nmcli for any individual subprocess call.
NMCLI_TIMEOUT_SECONDS = 30

# Polling defaults used when waiting for a freshly issued connection to come up.
DEFAULT_POLL_INTERVAL_SECONDS = 3
DEFAULT_POLL_TIMEOUT_SECONDS = 30


@dataclass(frozen=True)
class WifiNetwork:
    """A nearby WiFi network as reported by `nmcli device wifi list`."""

    ssid: str
    signal: int  # 0-100, higher is better
    security: str  # e.g. "WPA2", "--" for open networks


@dataclass(frozen=True)
class SavedProfile:
    """A saved NetworkManager Wi-Fi *client* profile (never AP / Hotspot)."""

    name: str
    priority: int


def _run_nmcli(args: List[str], timeout: int = NMCLI_TIMEOUT_SECONDS) -> subprocess.CompletedProcess:
    """Run an nmcli command and return the CompletedProcess.

    Raises subprocess.CalledProcessError on non-zero exit so callers can decide
    how to react. Uses `-t` (terse) friendly callers should pass `-t` themselves
    when they need machine-readable output.
    """
    cmd = ["nmcli", *args]
    logger.debug("Running: %s", " ".join(cmd))
    return subprocess.run(
        cmd,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _profile_mode(name: str) -> Optional[str]:
    """Return the lowercased ``802-11-wireless.mode`` of profile ``name``.

    Returns ``None`` if nmcli could not be run / the profile could not be read,
    and ``""`` if the profile was read but reports no mode.
    """
    try:
        mode_result = _run_nmcli(
            ["-t", "-f", "802-11-wireless.mode", "connection", "show", name],
            timeout=10,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("Could not read Wi-Fi mode for %s: %s", name, exc)
        return None

    # With a single `-f` field, nmcli often prints just the value (no key prefix).
    mode = ""
    raw_lines = [ln.strip() for ln in mode_result.stdout.splitlines() if ln.strip()]
    if len(raw_lines) == 1 and ":" not in raw_lines[0]:
        mode = raw_lines[0].lower()
    else:
        for line in raw_lines:
            if line.startswith("802-11-wireless.mode:"):
                mode = line.split(":", 1)[1].strip().lower()
                break
    return mode


def wifi_station_connected(interface: str = "wlan0") -> bool:
    """Return True if ``interface`` is associated as a Wi-Fi *client* (STA).

    USB gadget / Ethernet can provide ``CONNECTIVITY=full`` while this
    interface is still disconnected, so we must not infer Wi-Fi from global NM
    connectivity alone.

    Returns False when the interface is down, disconnected, or acting as an
    access point (``802-11-wireless.mode`` ``ap``), e.g. our own captive-portal
    hotspot profile.
    """
    try:
        result = _run_nmcli(["device", "show", interface], timeout=10)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("nmcli device show %s failed: %s", interface, exc)
        return False

    state_val: Optional[str] = None
    conn_val: Optional[str] = None
    for raw in result.stdout.splitlines():
        line = raw.strip()
        if line.startswith("GENERAL.STATE:"):
            state_val = line.split(":", 1)[1].strip()
        elif line.startswith("GENERAL.CONNECTION:"):
            conn_val = line.split(":", 1)[1].strip()

    if not state_val:
        return False
    # NM uses state code 100 for NM_DEVICE_STATE_ACTIVATED ("connected").
    tokens = state_val.split()
    code_ok = bool(tokens) and tokens[0] == "100"
    if "(connected)" not in state_val and not code_ok:
        return False
    if not conn_val or conn_val == "--":
        return False

    mode = _profile_mode(conn_val)
    if mode is None:
        return False
    if mode == "ap":
        return False
    if not mode:
        # Not a wireless connection profile (unexpected on wlan0); play safe.
        return False
    return True


def poll_until_wifi_station(
    interface: str = "wlan0",
    timeout_seconds: int = DEFAULT_POLL_TIMEOUT_SECONDS,
    interval_seconds: int = DEFAULT_POLL_INTERVAL_SECONDS,
) -> bool:
    """Block until ``wifi_station_connected`` becomes true or timeout elapses."""
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if wifi_station_connected(interface=interface):
            return True
        time.sleep(interval_seconds)
    return wifi_station_connected(interface=interface)


def scan_networks(interface: str = "wlan0") -> List[WifiNetwork]:
    """Return a list of nearby WiFi networks, sorted by signal strength.

    Duplicate SSIDs (e.g. mesh networks broadcasting on multiple bands) are
    collapsed to the strongest entry so the dropdown stays clean.
    """
    # `--rescan yes` forces NM to refresh its cache; without it the list can be
    # stale right after boot when the captive portal is being shown.
    try:
        _run_nmcli(["device", "wifi", "rescan", "ifname", interface], timeout=15)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        # A failed rescan isn't fatal, the cached list may still be useful.
        logger.warning("WiFi rescan failed: %s", exc)

    try:
        result = _run_nmcli(
            ["-t", "-f", "SSID,SIGNAL,SECURITY", "device", "wifi", "list", "ifname", interface]
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        logger.error("nmcli wifi list failed: %s", exc)
        return []

    by_ssid: dict[str, WifiNetwork] = {}
    for line in result.stdout.splitlines():
        # Terse output is colon-separated; literal colons in the SSID are
        # escaped as `\:`. Splitting with a negative lookbehind keeps them
        # intact.
        parts = _split_terse(line)
        if len(parts) < 3:
            continue
        ssid_raw, signal_raw, security = parts[0], parts[1], parts[2]
        ssid = ssid_raw.strip()
        if not ssid:
            # Hidden networks come through with an empty SSID; skip them since
            # the user can't pick what they can't see.
            continue
        try:
            signal = int(signal_raw)
        except ValueError:
            signal = 0
        existing = by_ssid.get(ssid)
        if existing is None or signal > existing.signal:
            by_ssid[ssid] = WifiNetwork(ssid=ssid, signal=signal, security=security or "--")

    return sorted(by_ssid.values(), key=lambda n: n.signal, reverse=True)


def _split_terse(line: str) -> List[str]:
    """Split an nmcli `-t` line on unescaped colons.

    nmcli escapes literal colons inside fields as `\\:`; splitting naively on
    `:` mangles SSIDs that contain colons. This is a small state machine that
    respects the escape character.
    """
    parts: List[str] = []
    current: List[str] = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            current.append(line[i + 1])
            i += 2
            continue
        if ch == ":":
            parts.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    parts.append("".join(current))
    return parts


def list_saved_wifi_profiles() -> List[SavedProfile]:
    """Return saved NetworkManager Wi-Fi **client** profiles, best priority first.

    Excludes AP-mode profiles and this helper's own ``Hotspot`` profile. No
    profile-id prefix is assumed: profiles created elsewhere (e.g. by Raspberry
    Pi Imager) are valid saved networks too. Returns ``[]`` if nmcli fails.
    """
    # Imported lazily: ap_manager imports this module at import time.
    from network import ap_manager

    try:
        result = _run_nmcli(
            ["-t", "-f", "NAME,TYPE,AUTOCONNECT-PRIORITY", "connection", "show"],
            timeout=15,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("Could not list saved connections: %s", exc)
        return []

    profiles: List[SavedProfile] = []
    for line in result.stdout.splitlines():
        parts = _split_terse(line)
        if len(parts) < 3:
            continue
        name, conn_type, priority_raw = parts[0], parts[1].strip(), parts[2].strip()
        if conn_type != "802-11-wireless":
            continue
        if name == ap_manager.HOTSPOT_CONNECTION_NAME:
            continue
        # If the mode can't be read (None) we keep the profile: wrongly
        # skipping a real saved network is worse than one failed `up` attempt.
        if _profile_mode(name) == "ap":
            continue
        try:
            priority = int(priority_raw)
        except ValueError:
            priority = 0
        profiles.append(SavedProfile(name=name, priority=priority))

    # sorted() is stable, so equal priorities keep nmcli's listing order.
    return sorted(profiles, key=lambda p: p.priority, reverse=True)


def has_saved_wifi_profiles() -> bool:
    """Return True if at least one saved Wi-Fi client profile exists."""
    return bool(list_saved_wifi_profiles())


def enable_autoconnect(interface: str = "wlan0") -> None:
    """Re-enable NetworkManager autoconnect on ``interface`` (best effort).

    ``nmcli device disconnect`` (used when preparing the hotspot) blocks
    autoconnect on the device until this is run. Errors are logged and ignored.
    """
    try:
        _run_nmcli(["device", "set", interface, "autoconnect", "yes"], timeout=10)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        logger.warning("Could not re-enable autoconnect on %s: %s", interface, exc)


def _nmcli_ok(args: List[str], timeout: int) -> bool:
    """Run nmcli, returning True on success and False on any failure (never raises)."""
    try:
        _run_nmcli(args, timeout=timeout)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        logger.debug("nmcli %s failed: %s", " ".join(args), exc)
        return False


def try_connect_saved_profiles(
    interface: str = "wlan0",
    per_profile_timeout: int = 30,
    budget_seconds: Optional[float] = None,
    scan_settle_seconds: float = 5,
) -> bool:
    """Actively try to bring up saved Wi-Fi profiles on ``interface``.

    Steps: radio on + device autoconnect on, rescan, then ``connection up`` for
    each saved profile in priority order, stopping at the first that gets
    ``interface`` associated as a client. Returns ``wifi_station_connected()``.

    If ``budget_seconds`` is given, the whole scan/try cycle is repeated until
    that time budget is used up (used by the portal retry, where the AP is
    down while we try). Otherwise a single pass is made.

    Never raises, and never deletes or modifies any profile.
    """
    deadline = None if budget_seconds is None else time.monotonic() + budget_seconds
    profiles = list_saved_wifi_profiles()
    if not profiles:
        logger.info("No saved Wi-Fi profiles to try.")
        return wifi_station_connected(interface=interface)

    _nmcli_ok(["radio", "wifi", "on"], timeout=10)
    _nmcli_ok(["device", "set", interface, "autoconnect", "yes"], timeout=10)

    while True:
        # The AP may be down, in which case scans can fail; that's fine.
        _nmcli_ok(["device", "wifi", "rescan", "ifname", interface], timeout=15)
        if scan_settle_seconds > 0:
            time.sleep(scan_settle_seconds)

        for profile in profiles:
            timeout = per_profile_timeout
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 1:
                    break
                timeout = max(1, min(per_profile_timeout, int(remaining)))
            logger.info("Trying saved Wi-Fi profile %r on %s...", profile.name, interface)
            up_ok = _nmcli_ok(
                ["-w", str(timeout), "connection", "up", "id", profile.name, "ifname", interface],
                timeout=timeout + 10,
            )
            if up_ok and wifi_station_connected(interface=interface):
                logger.info("Connected to saved Wi-Fi profile %r.", profile.name)
                return True
            logger.info("Saved Wi-Fi profile %r did not connect.", profile.name)

        if deadline is None or deadline - time.monotonic() <= scan_settle_seconds + 5:
            break

    return wifi_station_connected(interface=interface)


def fix_autoconnect_retries() -> None:
    """Set ``connection.autoconnect-retries`` to 0 on saved profiles that lack it.

    0 means "retry indefinitely" in NetworkManager, so a slow router can't
    permanently exhaust NM's retries (default 4) on an already-deployed
    profile. Touches that one property only; best effort, never raises.
    """
    for profile in list_saved_wifi_profiles():
        try:
            current = _run_nmcli(
                ["-g", "connection.autoconnect-retries", "connection", "show", profile.name],
                timeout=10,
            ).stdout.strip()
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            logger.debug("Could not read autoconnect-retries for %r: %s", profile.name, exc)
            continue
        if current == "0":
            continue
        logger.info(
            "Setting connection.autoconnect-retries=0 on %r (was %r).", profile.name, current
        )
        _nmcli_ok(
            ["connection", "modify", profile.name, "connection.autoconnect-retries", "0"],
            timeout=15,
        )


def save_wifi_profile_for_reboot(ssid: str, password: Optional[str]) -> tuple[bool, str]:
    """Persist a Wi-Fi profile for **after reboot** without activating it now.

    On a Raspberry Pi with one Wi-Fi radio, ``nmcli device wifi connect`` would
    immediately switch ``wlan0`` from AP (hotspot) to client mode, which drops
    the captive portal for anyone connected to the hotspot AP. Instead
    we add (or replace) a NetworkManager connection for **this SSID only**,
    with ``autoconnect`` enabled. Other SSIDs saved earlier are left in place so
    traveling between known networks does not wipe previous credentials.

    Returns ``(True, summary_message)`` or ``(False, error_text)``.
    """
    ssid = ssid.strip()
    if not ssid:
        return False, "SSID is required."

    conn_id = portal_wifi_connection_id(ssid)

    # One-time migration away from the legacy single-profile layout.
    subprocess.run(
        ["nmcli", "connection", "delete", LEGACY_PORTAL_WIFI_CON_NAME],
        capture_output=True,
        text=True,
        timeout=NMCLI_TIMEOUT_SECONDS,
    )
    # Replace only this SSID's slot (e.g. password change) without touching others.
    subprocess.run(
        ["nmcli", "connection", "delete", conn_id],
        capture_output=True,
        text=True,
        timeout=NMCLI_TIMEOUT_SECONDS,
    )

    # Do not pin `ifname` here: while the captive-portal hotspot is active,
    # binding `wlan0` on an inactive profile can make `connection add` fail
    # ("device busy"). NM will attach this profile to the default Wi-Fi NIC when
    # it comes up after reboot.
    args = [
        "connection",
        "add",
        "type",
        "wifi",
        "con-name",
        conn_id,
        "ssid",
        ssid,
        "ipv4.method",
        "auto",
        "ipv6.method",
        "auto",
        "connection.autoconnect",
        "yes",
        # Prefer portal-saved profiles over generic autoconnect entries once the
        # Hotspot profile from this session is gone.
        "connection.autoconnect-priority",
        "100",
        # 0 = retry indefinitely. NM's default (global, typically 4) would stop
        # auto-connecting after a few failures, e.g. when the Pi boots before
        # the router after a power cut.
        "connection.autoconnect-retries",
        "0",
    ]
    if password:
        args += ["wifi-sec.key-mgmt", "wpa-psk", "wifi-sec.psk", password]
    else:
        args += ["wifi-sec.key-mgmt", "none"]

    try:
        result = _run_nmcli(args, timeout=45)
    except subprocess.CalledProcessError as exc:
        message = (exc.stderr or exc.stdout or str(exc)).strip()
        logger.error("nmcli connection add failed: %s", message)
        return False, message or "Could not save Wi-Fi profile."
    except subprocess.TimeoutExpired:
        logger.error("nmcli connection add timed out for SSID=%s", ssid)
        return False, "Timed out while saving the Wi-Fi profile."

    detail = result.stdout.strip()
    return True, detail or f'Saved profile for "{ssid}" (will connect after reboot).'


def connect_to_wifi(ssid: str, password: Optional[str], interface: str = "wlan0") -> tuple[bool, str]:
    """Attempt to connect to the given SSID immediately (tears down any AP on wlan0).

    Returns `(success, message)`. When `password` is None or empty, the network
    is treated as open. NetworkManager creates a persistent connection profile
    on success, so the credentials survive across reboots.

    Not used from the captive portal UI on single-radio devices; see
    :func:`save_wifi_profile_for_reboot` instead.
    """
    if not ssid:
        return False, "SSID is required."

    args = ["device", "wifi", "connect", ssid, "ifname", interface]
    if password:
        args += ["password", password]

    try:
        result = _run_nmcli(args, timeout=45)
    except subprocess.CalledProcessError as exc:
        # nmcli returns useful error text on stderr (e.g. "Secrets were
        # required, but not provided" for wrong passwords).
        message = (exc.stderr or exc.stdout or str(exc)).strip()
        logger.error("nmcli connect failed: %s", message)
        return False, message or "Failed to connect."
    except subprocess.TimeoutExpired:
        logger.error("nmcli connect timed out for SSID=%s", ssid)
        return False, "Timed out waiting for the network to associate."

    return True, result.stdout.strip() or "Connected."

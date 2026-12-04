#!/usr/bin/env python3
"""Boot-time WiFi configurator orchestrator.

Flow:
  1. Check whether any saved Wi-Fi client profile exists in NetworkManager.
  2. Wait for ``wlan0`` to associate as a Wi-Fi *client* (infrastructure
     mode). USB gadget / Ethernet Internet does not count — only a real STA
     link skips the portal.
       * No saved profile (fresh device): short wait (30 s), then portal.
       * Saved profile(s) exist (e.g. after a power cut the Pi boots before the
         router): wait much longer (default 3 min) and actively retry the saved
         profiles every 30 s, so a slow router never opens the portal.
  3. If a client association is detected, exit cleanly so the rest of the boot
     continues normally and downstream services start.
  4. Otherwise, bring up a captive-portal access point and serve the Flask
     configuration UI on http://192.168.4.1/. The user picks a network,
     submits credentials, and clicks Reboot. The reboot tears everything down
     and on next boot we'll connect to the saved network and exit at step 3.
  5. While the portal is up and saved profiles exist, a watcher thread
     periodically (when nobody is using the portal) takes the AP down, retries
     the saved profiles, and either exits 0 once Wi-Fi is back or restores the
     AP. All of this runs inside this one process so that
     ``systemctl is-active wifi_configurator.service`` stays truthful for
     other services (e.g. CharlieBoard) for the whole time.

This script is intended to run as root via systemd (see
deployment/wifi_configurator.service). It assumes NetworkManager is the
active network backend, which is the default on Raspberry Pi OS Trixie.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
import time
from typing import Callable, Optional

from werkzeug.serving import make_server

from network import ap_manager, connectivity
from network.env_path import resolve_env_file_path
from portal.server import create_app


def _env_int(name: str, default: int) -> int:
    """Read a non-negative integer from the environment, else ``default``."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        logging.warning("Ignoring invalid %s=%r (expected an integer).", name, raw)
        return default
    if value < 0:
        logging.warning("Ignoring negative %s=%r.", name, raw)
        return default
    return value


# How long we'll wait at boot for wlan0 to join a Wi-Fi network as a client
# before giving up and showing the portal when NO saved Wi-Fi profile exists
# (fresh device). 30s covers most slow-association cases without making a
# first-time setup annoyingly slow.
INITIAL_WIFI_CLIENT_WAIT_SECONDS = 30

# Same, but when saved profile(s) exist. After a power cut the Pi usually boots
# before the router, so give the router a few minutes (default 3) to come back
# before opening the portal. The portal's background retry covers slower routers. Env: SAVED_PROFILE_WAIT_SECONDS.
SAVED_PROFILE_WAIT_SECONDS = _env_int("SAVED_PROFILE_WAIT_SECONDS", 180)

# During that wait, how often to actively retry the saved profiles (in
# addition to NetworkManager's own autoconnect).
SAVED_PROFILE_RETRY_INTERVAL_SECONDS = 30

# How often to poll for a Wi-Fi client association while waiting.
WIFI_POLL_INTERVAL_SECONDS = 3

# While the portal is up (and saved profiles exist): how often the watcher
# considers tearing the AP down to retry them. Env: PORTAL_RETRY_INTERVAL_SECONDS.
PORTAL_RETRY_INTERVAL_SECONDS = _env_int("PORTAL_RETRY_INTERVAL_SECONDS", 120)

# The portal must have seen no HTTP request for this long before a retry.
PORTAL_IDLE_BEFORE_RETRY_SECONDS = 180

# Time budget per retry attempt (the AP is down while it runs).
PORTAL_RETRY_CONNECT_SECONDS = 30

# ── AP credentials ──────────────────────────────────────────────────────────
# These are the SSID and WPA2 passphrase of the temporary setup hotspot.
# Change them before deploying (via setup.sh args, env vars, or edit here).
# See the README → Configuration section for full details.
DEFAULT_AP_SSID = "PiWifiSetup"
DEFAULT_AP_PASSWORD = "setupwifi"

# Publicly-known default passwords we refuse to start with — anyone who reads
# this repo would know them. setup.sh enforces the same policy at install
# time; this is a defense-in-depth check for hand-edited unit files.
KNOWN_INSECURE_AP_PASSWORDS = frozenset({DEFAULT_AP_PASSWORD})

# Bind the portal to the AP gateway IP only, not 0.0.0.0. This way the portal
# is never exposed on Ethernet/USB-gadget interfaces if any happen to be up
# while the AP is active.
PORTAL_HOST = ap_manager.AP_GATEWAY_IP
PORTAL_PORT = 80


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def _shutdown_event() -> threading.Event:
    """Return an Event that gets set when SIGTERM/SIGINT is received."""
    event = threading.Event()

    def _handle(signum, _frame):
        logging.info("Received signal %s, beginning shutdown.", signum)
        event.set()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    return event


def choose_wait_seconds(has_saved_profiles: bool) -> int:
    """How long to wait for a Wi-Fi client link before opening the portal."""
    if has_saved_profiles:
        return SAVED_PROFILE_WAIT_SECONDS
    return INITIAL_WIFI_CLIENT_WAIT_SECONDS


def _wait_for_wifi_client(shutdown: threading.Event, wait_seconds: int, saved: bool) -> bool:
    """Wait up to ``wait_seconds`` for wlan0 to become a Wi-Fi client.

    If ``saved`` is true, additionally retry the saved profiles actively every
    ``SAVED_PROFILE_RETRY_INTERVAL_SECONDS``. Returns True as soon as wlan0 is
    associated; False on timeout or when ``shutdown`` is set.
    """
    start = time.monotonic()
    deadline = start + wait_seconds
    next_retry = start + SAVED_PROFILE_RETRY_INTERVAL_SECONDS
    attempt = 0

    while True:
        if connectivity.wifi_station_connected():
            return True
        now = time.monotonic()
        if shutdown.is_set() or now >= deadline:
            return False
        if saved and now >= next_retry:
            attempt += 1
            logging.info(
                "Saved Wi-Fi profile(s) exist but wlan0 is not connected yet "
                "(%ds elapsed of %ds); active retry #%d...",
                int(now - start),
                wait_seconds,
                attempt,
            )
            if connectivity.try_connect_saved_profiles():
                return True
            next_retry = time.monotonic() + SAVED_PROFILE_RETRY_INTERVAL_SECONDS
            continue
        shutdown.wait(min(WIFI_POLL_INTERVAL_SECONDS, max(0.0, deadline - now)))


# Outcomes of portal_retry_step().
RETRY_SKIPPED_USER_SAVED = "skipped_user_saved"
RETRY_SKIPPED_ACTIVE = "skipped_active"
RETRY_SKIPPED_CLIENTS = "skipped_clients"
RETRY_RECOVERED = "recovered"
RETRY_RESTORED = "restored"
RETRY_RESTORE_FAILED = "restore_failed"


def portal_retry_step(
    *,
    now: float,
    last_request: float,
    user_saved: bool,
    ap_has_clients: Callable[[], bool],
    teardown: Callable[[], None],
    try_connect: Callable[[], bool],
    setup_ap: Callable[[], None],
    idle_before_retry: float = PORTAL_IDLE_BEFORE_RETRY_SECONDS,
) -> str:
    """One iteration of the portal retry watcher (all side effects injected).

    Never tears the AP down if the user saved credentials (a reboot is coming),
    if the portal saw a request within ``idle_before_retry`` seconds, or if any
    client is associated to the AP. Otherwise: tear the AP down, try the saved
    profiles, and either report ``recovered`` or restore the AP. Never raises.
    """
    if user_saved:
        return RETRY_SKIPPED_USER_SAVED
    if now - last_request < idle_before_retry:
        return RETRY_SKIPPED_ACTIVE
    if ap_has_clients():
        return RETRY_SKIPPED_CLIENTS

    logging.info("Portal idle with no clients; taking AP down to retry saved Wi-Fi profiles.")
    try:
        teardown()
    except Exception:
        logging.exception("AP teardown raised during retry; continuing.")

    try:
        connected = try_connect()
    except Exception:
        logging.exception("Retrying saved Wi-Fi profiles raised; treating as failed.")
        connected = False
    if connected:
        logging.info("Saved Wi-Fi reconnected on its own; leaving portal mode.")
        return RETRY_RECOVERED

    logging.warning("Saved Wi-Fi still unavailable; restoring the setup portal AP.")
    try:
        setup_ap()
    except Exception:
        logging.exception("Could not restore the AP after retry; will try again next interval.")
        return RETRY_RESTORE_FAILED
    return RETRY_RESTORED


def _run_portal(
    ap_state: ap_manager.APState,
    env_file_path: Optional[str],
    shutdown: threading.Event,
    ap_ssid: str,
    ap_password: str,
    saved: bool,
) -> int:
    """Serve the portal until the orchestrator decides to stop; return exit code.

    `on_success` is called by the portal when the reboot button is pressed,
    giving us a hook to tear the AP down before the system actually reboots.

    If ``saved`` is true a watcher thread periodically retries the saved Wi-Fi
    profiles (see ``portal_retry_step``); on success the portal is stopped and
    this returns 0.
    """
    ap_lock = threading.Lock()  # serialises AP teardown/setup between threads
    ap_holder = {"state": ap_state}
    rebooting = threading.Event()
    watcher_stop = threading.Event()
    recovered = threading.Event()

    def on_success() -> None:
        # The reboot endpoint already schedules `sleep 2 && reboot`; we use
        # that window to release iptables/dnsmasq/nmcli resources so nothing
        # lingers if the reboot is somehow cancelled.
        rebooting.set()
        with ap_lock:
            ap_manager.teardown_ap(ap_holder["state"])

    app = create_app(env_file_path=env_file_path, on_success=on_success)

    # werkzeug's make_server (rather than app.run) so that other threads can
    # call server.shutdown(). Werkzeug is already a Flask dependency.
    try:
        server = make_server(PORTAL_HOST, PORTAL_PORT, app, threaded=True)
    except OSError as exc:
        logging.error("Portal failed to bind to %s:%s: %s", PORTAL_HOST, PORTAL_PORT, exc)
        ap_manager.teardown_ap(ap_state)
        raise

    server_error: list[BaseException] = []

    def _serve() -> None:
        try:
            server.serve_forever()
        except BaseException as exc:  # pragma: no cover - defensive
            server_error.append(exc)

    server_thread = threading.Thread(target=_serve, name="portal-server", daemon=True)
    server_thread.start()

    def _user_saved() -> bool:
        with app.config["STATUS_LOCK"]:
            return bool(
                rebooting.is_set()
                or app.config["USER_SAVED_CREDENTIALS"]
                or app.config["STATUS"]["state"] == "connecting"
            )

    def _last_request() -> float:
        with app.config["STATUS_LOCK"]:
            return float(app.config["LAST_REQUEST_TS"])

    def _teardown() -> None:
        ap_manager.teardown_ap(ap_holder["state"])

    def _setup() -> None:
        ap_holder["state"] = ap_manager.setup_ap(ssid=ap_ssid, password=ap_password)

    def _watch() -> None:
        while not watcher_stop.wait(PORTAL_RETRY_INTERVAL_SECONDS):
            with ap_lock:
                if watcher_stop.is_set():
                    return
                outcome = portal_retry_step(
                    now=time.monotonic(),
                    last_request=_last_request(),
                    user_saved=_user_saved(),
                    ap_has_clients=ap_manager.ap_has_clients,
                    teardown=_teardown,
                    try_connect=lambda: connectivity.try_connect_saved_profiles(
                        budget_seconds=PORTAL_RETRY_CONNECT_SECONDS
                    ),
                    setup_ap=_setup,
                )
            logging.info("Portal retry check: %s", outcome)
            if outcome == RETRY_RECOVERED:
                recovered.set()
                return

    watcher: Optional[threading.Thread] = None
    if saved:
        logging.info(
            "Saved Wi-Fi profile(s) exist: will retry them every %ds while the portal is "
            "idle (no requests for %ds, no AP clients).",
            PORTAL_RETRY_INTERVAL_SECONDS,
            PORTAL_IDLE_BEFORE_RETRY_SECONDS,
        )
        watcher = threading.Thread(target=_watch, name="portal-retry-watcher", daemon=True)
        watcher.start()
    else:
        logging.info("No saved Wi-Fi profiles; portal will stay up until configured.")

    try:
        while not shutdown.is_set() and not recovered.is_set():
            if not server_thread.is_alive():
                raise RuntimeError(f"Portal server stopped unexpectedly: {server_error!r}")
            shutdown.wait(1.0)
    finally:
        watcher_stop.set()
        if watcher is not None:
            watcher.join(timeout=PORTAL_RETRY_CONNECT_SECONDS + 30)
        server.shutdown()
        server_thread.join(timeout=10)
        server.server_close()
        # Idempotent: no-op if the AP is already down (reboot, recovery).
        ap_manager.teardown_ap(ap_holder["state"])
        connectivity.enable_autoconnect()

    if recovered.is_set():
        logging.info("Exiting after recovering saved Wi-Fi.")
    return 0


def main() -> int:
    _configure_logging()
    shutdown = _shutdown_event()

    ap_ssid = os.environ.get("AP_SSID", DEFAULT_AP_SSID)
    ap_password = os.environ.get("AP_PASSWORD", DEFAULT_AP_PASSWORD)

    if ap_password in KNOWN_INSECURE_AP_PASSWORDS:
        logging.error(
            "AP_PASSWORD is set to the publicly-known default %r. Refusing to "
            "start the captive portal — anyone within radio range could join "
            "the AP and reconfigure this device. Edit "
            "/etc/systemd/system/wifi_configurator.service (or re-run "
            "deployment/setup.sh with --ap-password) to set a strong value.",
            ap_password,
        )
        return 1

    saved = connectivity.has_saved_wifi_profiles()
    wait_seconds = choose_wait_seconds(saved)
    if saved:
        logging.info(
            "Saved Wi-Fi profile(s) found; waiting up to %ds for wlan0 to join one "
            "(actively retrying every %ds) before opening the captive portal.",
            wait_seconds,
            SAVED_PROFILE_RETRY_INTERVAL_SECONDS,
        )
        # Already-deployed profiles may have NM's default (finite) retry count.
        try:
            connectivity.fix_autoconnect_retries()
        except Exception:
            logging.exception("Could not update autoconnect-retries on saved profiles.")
    else:
        logging.info(
            "No saved Wi-Fi profiles; waiting up to %ds for wlan0 to join a Wi-Fi "
            "network as a client before opening the captive portal.",
            wait_seconds,
        )

    if _wait_for_wifi_client(shutdown, wait_seconds, saved):
        logging.info(
            "wlan0 is associated with a Wi-Fi network (client mode); skipping captive portal."
        )
        return 0

    if shutdown.is_set():
        return 0

    logging.warning(
        "wlan0 has no Wi-Fi client connection after %ds (%s); starting captive portal AP "
        "(USB/Ethernet Internet alone does not skip this step).",
        wait_seconds,
        "saved profiles did not connect" if saved else "no saved profiles",
    )
    env_file_path = resolve_env_file_path()
    logging.info(
        ".env path: %s (set ENV_FILE_PATH in the unit to override)",
        env_file_path,
    )
    try:
        ap_state = ap_manager.setup_ap(ssid=ap_ssid, password=ap_password)
    except (OSError, ValueError, RuntimeError) as exc:
        logging.error("Failed to bring up access point: %s", exc)
        return 1

    try:
        return _run_portal(
            ap_state=ap_state,
            env_file_path=env_file_path,
            shutdown=shutdown,
            ap_ssid=ap_ssid,
            ap_password=ap_password,
            saved=saved,
        )
    except Exception:
        logging.exception("Portal crashed; tearing down AP.")
        ap_manager.teardown_ap(ap_state)
        return 1


if __name__ == "__main__":
    sys.exit(main())

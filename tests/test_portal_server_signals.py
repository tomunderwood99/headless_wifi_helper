from portal import server


def test_requests_update_last_request_ts_and_saving_sets_flag(monkeypatch, tmp_path):
    app = server.create_app(env_file_path=str(tmp_path / ".env"))
    app.config["LAST_REQUEST_TS"] = -1.0
    client = app.test_client()
    client.get("/generate_204")  # captive-portal probes count as activity
    assert app.config["LAST_REQUEST_TS"] > 0
    assert app.config["USER_SAVED_CREDENTIALS"] is False

    monkeypatch.setattr(
        server.connectivity, "save_wifi_profile_for_reboot", lambda ssid, password: (True, "ok")
    )
    server._attempt_connection(app, "Home", "pw", "")
    assert app.config["USER_SAVED_CREDENTIALS"] is True


def test_failed_save_does_not_set_flag(monkeypatch, tmp_path):
    app = server.create_app(env_file_path=str(tmp_path / ".env"))
    monkeypatch.setattr(
        server.connectivity, "save_wifi_profile_for_reboot", lambda ssid, password: (False, "bad")
    )
    server._attempt_connection(app, "Home", "pw", "")
    assert app.config["USER_SAVED_CREDENTIALS"] is False

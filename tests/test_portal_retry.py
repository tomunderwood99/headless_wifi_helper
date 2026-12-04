import wifi_configurator as wc


class Recorder:
    def __init__(self, connect=False, setup_raises=False, clients=False):
        self.calls = []
        self.connect = connect
        self.setup_raises = setup_raises
        self.clients = clients

    def ap_has_clients(self):
        self.calls.append("clients")
        return self.clients

    def teardown(self):
        self.calls.append("teardown")

    def try_connect(self):
        self.calls.append("try_connect")
        return self.connect

    def setup_ap(self):
        self.calls.append("setup_ap")
        if self.setup_raises:
            raise RuntimeError("boom")


def step(rec, *, now=1000.0, last_request=0.0, user_saved=False):
    return wc.portal_retry_step(
        now=now,
        last_request=last_request,
        user_saved=user_saved,
        ap_has_clients=rec.ap_has_clients,
        teardown=rec.teardown,
        try_connect=rec.try_connect,
        setup_ap=rec.setup_ap,
        idle_before_retry=180,
    )


def test_recently_active_portal_is_left_alone():
    rec = Recorder()
    assert step(rec, now=1000, last_request=900) == wc.RETRY_SKIPPED_ACTIVE
    assert "teardown" not in rec.calls


def test_clients_connected_is_left_alone():
    rec = Recorder(clients=True)
    assert step(rec) == wc.RETRY_SKIPPED_CLIENTS
    assert "teardown" not in rec.calls


def test_user_saved_is_left_alone():
    rec = Recorder()
    assert step(rec, user_saved=True) == wc.RETRY_SKIPPED_USER_SAVED
    assert rec.calls == []


def test_idle_and_connect_succeeds():
    rec = Recorder(connect=True)
    assert step(rec) == wc.RETRY_RECOVERED
    assert rec.calls.count("teardown") == 1
    assert "setup_ap" not in rec.calls


def test_idle_and_connect_fails_restores_ap():
    rec = Recorder(connect=False)
    assert step(rec) == wc.RETRY_RESTORED
    assert rec.calls == ["clients", "teardown", "try_connect", "setup_ap"]


def test_setup_ap_raising_does_not_crash():
    rec = Recorder(connect=False, setup_raises=True)
    assert step(rec) == wc.RETRY_RESTORE_FAILED


def test_try_connect_raising_is_treated_as_failure():
    rec = Recorder()
    rec.try_connect = lambda: (_ for _ in ()).throw(RuntimeError("x"))
    assert step(rec) == wc.RETRY_RESTORED

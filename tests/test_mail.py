import asyncio

import pytest

from facade import disclose, keychain, mail, store
from tests.test_labeler import fake_security

SENDER = "facade.test@example.com"
CAND = {"registrable": "lemonde.ltd", "domain": "lemonde.ltd", "score": 30,
        "evidence": [{"points": 30, "why": "same name on a different domain", "imitates": "Le Monde", "real": "lemonde.fr"}]}


class FakeGmail:
    """Stands in for smtp.gmail.com: records logins and messages; refuses addresses in `refuse`."""
    def __init__(self, refuse=()):
        self.logins, self.sent, self.refuse = [], [], set(refuse)

    def login(self, sender, password):
        if password != "abcdefghijklmnop":
            raise mail.smtplib.SMTPAuthenticationError(535, b"bad credentials")
        self.logins.append(sender)
        return self

    def send_message(self, msg):
        if msg["To"] in self.refuse:
            raise mail.smtplib.SMTPRecipientsRefused({msg["To"]: (550, b"no such user")})
        self.sent.append(msg)

    def quit(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


@pytest.fixture
def gmail(monkeypatch):
    fake = FakeGmail()
    monkeypatch.setattr(mail, "_login", lambda sender, password: fake.login(sender, password))
    monkeypatch.setattr(keychain, "AVAILABLE", True)
    fake_security(monkeypatch)
    return fake


def _db(tmp_path):
    db = store.connect(tmp_path / "t.db")
    store.add_candidate(db, CAND, "Test CA", "Test log", "2026-11-23T10:00:00+00:00")
    store.add_candidate(db, {**CAND, "registrable": "lefigaro.ltd", "domain": "lefigaro.ltd"}, "", "t",
                        "2026-11-23T10:00:00+00:00")
    db.commit()
    store.set_verdict(db, "lemonde.ltd", "confirmed")
    disclose.save_contacts(db, "lemonde.ltd", {"registrar": "abuse@registrar.example", "host": "abuse@host.example",
                                               "outlet": "security@lemonde.example",
                                               "safebrowsing": "https://safebrowsing.example/"})
    disclose.save_contacts(db, "lefigaro.ltd", {"registrar": "abuse@other.example"})  # not confirmed: never sent
    return db


def test_outbox_is_unsent_emails_of_confirmed_domains_only(tmp_path):
    db = _db(tmp_path)
    disclose.save_contacts(db, "lemonde.ltd", {"host": "abuse@host.example\nBcc: everyone@example.com"})
    items = mail.outbox(db)
    assert [(i["target"], i["to"]) for i in items] == [("outlet", "security@lemonde.example"),
                                                       ("registrar", "abuse@registrar.example")]
    assert items[1]["subject"].startswith("Abuse report: lemonde[.]ltd") and "[your name]" in items[1]["body"]
    disclose.mark_sent(db, "lemonde.ltd", "outlet")
    assert [i["target"] for i in mail.outbox(db)] == ["registrar"]


def test_setup_checks_the_password_with_gmail_and_keeps_it_out_of_the_database(tmp_path, gmail):
    db = _db(tmp_path)
    with pytest.raises(mail.smtplib.SMTPAuthenticationError):
        mail.setup(db, SENDER, "Darwin", "wrong password")
    assert not mail.account(db)["ready"]
    mail.setup(db, SENDER, "Darwin", "abcd efgh ijkl mnop")  # as Google shows it
    assert mail.account(db) == {"from": SENDER, "name": "Darwin", "ready": True}
    assert keychain.get(mail.SERVICE, SENDER) == "abcdefghijklmnop"
    assert all(i["body"].endswith("Regards,\nDarwin") for i in mail.outbox(db))  # signed by the server, not the page
    assert "abcdefghijklmnop" not in "\n".join(db.iterdump())
    with pytest.raises(ValueError):
        mail.setup(db, "not an address", "Darwin", "abcdefghijklmnop")


def test_send_all_sends_what_you_confirmed_from_darwin_and_marks_it_sent(tmp_path, gmail):
    db = _db(tmp_path)
    with pytest.raises(RuntimeError, match="mail setup"):
        asyncio.run(mail.send_all(db, [("lemonde.ltd", "registrar")]))
    mail.setup(db, SENDER, "Darwin", "abcdefghijklmnop")
    gmail.refuse.add("abuse@host.example")
    chosen = [("lemonde.ltd", "registrar"), ("lemonde.ltd", "host"), ("lefigaro.ltd", "registrar")]
    out = asyncio.run(mail.send_all(db, chosen))
    assert [m["to"] for m in out["sent"]] == ["abuse@registrar.example"]  # unconfirmed lefigaro.ltd never goes out
    assert [f["to"] for f in out["failed"]] == ["abuse@host.example"] and "550" in out["failed"][0]["error"]
    [msg] = gmail.sent
    assert msg["From"] == f"Darwin <{SENDER}>" and msg["To"] == "abuse@registrar.example"
    body = msg.get_content()
    assert body.rstrip().endswith("Regards,\nDarwin") and "[your name]" not in body
    rows = {r["target"]: r["status"] for r in disclose.status(db, "lemonde.ltd")["contacts"]}
    assert rows == {"host": "prepared", "outlet": "prepared", "registrar": "sent", "safebrowsing": "prepared"}
    assert asyncio.run(mail.send_all(db, chosen))["sent"] == []  # sent ones aren't sent twice


def test_a_refused_password_says_why_instead_of_connection_closed(monkeypatch):
    """Gmail answers a bad password with 535, then hangs up on any retry: the login tries once and explains."""
    tries = []

    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            pass

        def ehlo(self):
            return 250, b"ok"

        def auth_plain(self, challenge=None):
            return "\0".join(["", self.user, self.password])

        def auth(self, mechanism, authobject):
            tries.append(mechanism)
            if len(tries) > 1:
                raise mail.smtplib.SMTPServerDisconnected("Connection unexpectedly closed")
            raise mail.smtplib.SMTPAuthenticationError(self.code, b"5.7.8 Username and Password not accepted")

        def close(self):
            pass
    monkeypatch.setattr(mail.smtplib, "SMTP_SSL", FakeSMTP)
    FakeSMTP.code = 535
    with pytest.raises(RuntimeError, match="didn't accept that app password.*2-Step Verification.*535"):
        mail._login(SENDER, "abcdefghijklmnop")
    assert tries == ["PLAIN"]  # one try, so Gmail's answer is the one you see
    FakeSMTP.code, tries[:] = 534, []
    with pytest.raises(RuntimeError, match="not the account's normal password"):
        mail._login(SENDER, "my normal password")

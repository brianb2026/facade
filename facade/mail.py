"""Sends the prepared report emails through your Gmail account, under the name you choose (e.g. Darwin).

Nothing goes out until you press Send all in the Confirmed tab and confirm the list of recipients. `facade mail setup`
checks the Gmail app password against Gmail once and keeps it in your macOS Keychain; it is never in a file or the
database. Each email is signed with the name and marked sent; failures stay unsent with the reason.
"""
from __future__ import annotations

import asyncio
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formataddr, make_msgid

from . import disclose, keychain, store

SMTP = ("smtp.gmail.com", 465)
SERVICE = "facade-mail"
EMAIL = re.compile(r"[^@\s<>,;:\"'()\[\]]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def account(db) -> dict:
    sender = store.get_setting(db, "mail_from")
    return {"from": sender, "name": store.get_setting(db, "mail_name"),
            "ready": bool(sender) and store.get_setting(db, "mail_ready") == sender}


def _login(sender: str, password: str) -> smtplib.SMTP_SSL:
    s = smtplib.SMTP_SSL(*SMTP, context=ssl.create_default_context(), timeout=30)
    try:
        s.ehlo()
        s.user, s.password = sender, password
        # One try: smtplib's login() retries a refused login with another method, Gmail hangs up on the retry,
        # and the real answer (535: password not accepted) is lost behind "Connection unexpectedly closed".
        s.auth("PLAIN", s.auth_plain)
    except smtplib.SMTPAuthenticationError as e:
        s.close()
        hint = ("Gmail wants an app password here, not the account's normal password" if e.smtp_code == 534 else
                f"Gmail didn't accept that app password for {sender}. Check that 2-Step Verification is on for this "
                "account, that the app password was made while signed in to this same account, and that you pasted "
                "all 16 letters")
        raise RuntimeError(f"{hint} (Gmail said {e.smtp_code})") from e
    except Exception:
        s.close()
        raise
    return s


def setup(db, sender: str, name: str, password: str) -> None:
    """Checks the app password against Gmail, then keeps it in the Keychain."""
    if not keychain.AVAILABLE:
        raise RuntimeError("sending needs the macOS Keychain to keep the app password")  # shortcut: Mac only
    if not EMAIL.fullmatch(sender) or not name.strip() or "\n" in name:
        raise ValueError("give the Gmail address and the name to send as, e.g. --from you@gmail.com --name Darwin")
    password = password.replace(" ", "")  # Google shows app passwords in groups of four
    _login(sender, password).quit()
    keychain.put(SERVICE, sender, password)
    store.set_setting(db, "mail_from", sender)
    store.set_setting(db, "mail_name", name.strip())
    store.set_setting(db, "mail_ready", sender)


def outbox(db) -> list[dict]:
    """Every prepared, unsent email to the contacts of confirmed domains: exactly what Send all would send."""
    rows = db.execute("SELECT d.registrable, d.target, d.contact FROM disclosures d JOIN verdicts v USING (registrable) "
                      "WHERE v.verdict = 'confirmed' AND d.status = 'prepared' AND d.target != 'safebrowsing' "
                      "ORDER BY d.registrable, d.target").fetchall()
    members, out, name = {}, [], store.get_setting(db, "mail_name")
    for domain, target, contact in rows:
        if not EMAIL.fullmatch(contact):  # contacts come from RDAP and security.txt: only plain addresses
            continue
        if domain not in members:
            members[domain] = store.candidates(db, registrable=domain, limit=1)[0]
        subject, body = disclose.message(target, members[domain], name).removeprefix("Subject: ").split("\n\n", 1)
        out.append({"domain": domain, "target": target, "to": contact, "subject": subject, "body": body})
    return out


def _send(sender: str, name: str, password: str, mails: list[dict]) -> list[str]:
    """Sends each email; returns "" or the error for each, in order. Runs off the event loop (smtplib blocks)."""
    results = []
    with _login(sender, password) as s:
        for m in mails:
            try:
                msg = EmailMessage()
                msg["From"], msg["To"], msg["Subject"] = formataddr((name, sender)), m["to"], m["subject"]
                msg["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[1])
                msg.set_content(m["body"].replace("[your name]", name))
                s.send_message(msg)
                results.append("")
            except Exception as e:  # one refused address must not stop the rest
                results.append(f"{type(e).__name__}: {e}"[:200])
    return results


async def send_all(db, chosen: list[tuple[str, str]]) -> dict:
    """Sends the outbox emails you confirmed ((domain, target) pairs), marks each sent, and reports failures."""
    a = account(db)
    password = keychain.get(SERVICE, a["from"]) if a["ready"] else None
    if not password:
        raise RuntimeError("sending isn't set up: run `facade mail setup --from you@gmail.com --name Darwin`")
    mails = [m for m in outbox(db) if (m["domain"], m["target"]) in set(chosen)]  # only what you saw and confirmed
    results = await asyncio.to_thread(_send, a["from"], a["name"], password, mails) if mails else []
    sent, failed = [], []
    for m, error in zip(mails, results):
        if error:
            failed.append({"domain": m["domain"], "target": m["target"], "to": m["to"], "error": error})
        else:
            disclose.mark_sent(db, m["domain"], m["target"])
            sent.append({"domain": m["domain"], "target": m["target"], "to": m["to"]})
    return {"sent": sent, "failed": failed}

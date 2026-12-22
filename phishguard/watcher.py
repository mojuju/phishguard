"""
Real-time inbox protection.

While it is on, a background thread checks the connected mailbox for new emails
every minute, analyses each one as soon as it arrives, and records an event that
the web page shows straight away (with a desktop notification for risky ones).

* Read-only, like every scan: new emails are fetched with BODY.PEEK[] and stay unread.
* Nothing is moved automatically. The user decides what goes to quarantine.
* It only alerts on emails that arrive after protection was turned on.
* It stops when the user turns it off, disconnects, or the session expires.

Checks every PHISHGUARD_WATCH_SECONDS seconds (default 60, minimum 15).
"""
from __future__ import annotations

import os
import threading
import time
from collections import deque

from .mailbox import MailboxError, MailSession

MAX_EVENTS = 200


def interval_seconds() -> int:
    try:
        return max(15, int(os.environ.get("PHISHGUARD_WATCH_SECONDS", 60)))
    except ValueError:
        return 60


class InboxWatcher:
    def __init__(self, session: MailSession, model, interval: int | None = None):
        self.session = session
        self.model = model
        self.interval = interval or interval_seconds()
        self.events: deque[dict] = deque(maxlen=MAX_EVENTS)
        self.next_id = 1
        self.last_uid = 0
        self.last_check: float | None = None
        self.started: float | None = None
        self.checked = 0
        self.error = ""
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop.is_set()

    def start(self) -> None:
        if self.running:
            return
        self.last_uid = self.session.latest_uid()          # baseline: only alert on new mail
        self.started = self.last_check = time.time()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="phishguard-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            self.check()

    def check(self) -> list[dict]:
        """Look for new emails once. Called by the thread, and directly by tests."""
        try:
            new, self.last_uid = self.session.new_messages(self.model, self.last_uid)
            self.error = ""
        except MailboxError as e:
            self.error = str(e)
            return []
        except Exception:                                    # connection dropped, server hiccup
            self.error = "Lost the connection to your mailbox. Connect again to keep real-time protection on."
            self.stop()
            return []
        added = []
        with self._lock:
            for m in reversed(new):                          # oldest first, so ids follow arrival order
                flags = sorted(m["flags"], key=lambda f: ["critical", "high", "medium", "low"].index(f["severity"]))
                event = {"id": self.next_id, "time": time.time(), "uid": m["uid"], "from": m["from"],
                         "subject": m["subject"], "label": m["label"], "score": m["score"],
                         "reason": flags[0]["detail"] if flags else "", "actions": m["actions"][:2],
                         "trust": m.get("trust")}
                self.next_id += 1
                self.events.append(event)
                added.append(event)
            self.checked += len(new)
            self.last_check = time.time()
        return added

    def status(self, after: int = 0) -> dict:
        with self._lock:
            events = [e for e in self.events if e["id"] > after]
        return {"watching": self.running, "interval": self.interval, "last_check": self.last_check,
                "started": self.started, "checked": self.checked, "error": self.error, "events": events}

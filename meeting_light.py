#!/usr/bin/env python3
"""
Drive an Olight Sphere lamp's color from your calendar — reading events LOCALLY
from macOS via EventKit (no Google API, no OAuth client, no iCal URL).

Why EventKit: when a Google Workspace admin disables the secret iCal address and
blocks third-party OAuth apps, the remaining way in is the OS itself. Add the
Google account in System Settings -> Internet Accounts (Apple's client is usually
allowed where custom apps aren't); macOS then keeps events synced locally and
this script reads them through EventKit using the OS's own authorization.

For the next timed event it runs a countdown on the lamp(s):
    T-10 min : light ON, solid BLUE
    T- 5 min : solid RED
    T- 2 min : flashing RED, until the meeting starts
    start    : light OFF, back to waiting for the following meeting

Setup
-----
1. System Settings -> Internet Accounts -> add your Google account, Calendars ON.
2. First run triggers a one-time macOS "allow Calendar access" prompt -> Allow.
3. Turn the phone's Bluetooth OFF — a lamp accepts only one proxy connection.

Usage
-----
    python meeting_light.py --list-calendars          # see what EventKit can read
    python meeting_light.py                            # all calendars, all lamps
    python meeting_light.py --calendar you@example.com
    python meeting_light.py --targets lamp-1,lamp-2
    python meeting_light.py --dry-run                  # log phases, leave lamps alone
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import threading
from datetime import datetime, timezone

from Foundation import NSDate
from EventKit import EKEventStore, EKEntityTypeEvent

from olight_ble import OlightMesh
from olight_ble.mesh import COLORS
from olight_home import HOME

log = logging.getLogger("meeting_light")

# Countdown boundaries (seconds before the meeting start).
BLUE_AT = 10 * 60
RED_AT = 5 * 60
FLASH_AT = 2 * 60

POLL = 60                 # how often to re-read the calendar while idle (seconds)
LOOKAHEAD = 24 * 3600     # how far ahead to look for "the next meeting" (seconds)
BLINK = 0.6               # flash half-period (seconds)

RED_HUE = COLORS["red"]
L_ON = 0x8000             # pure-colour lightness (HSL 50%)
L_OFF = 0x0000            # black — blink red off without changing hue


# ── EventKit calendar source ─────────────────────────────────────────────────
class Calendar:
    """Reads timed events from macOS Calendar via EventKit."""

    def __init__(self, name_filter: str | None = None):
        self._store = EKEventStore.alloc().init()
        self._filter = (name_filter or "").lower()
        self._grant_access()

    def _grant_access(self):
        done = threading.Event()
        state = {}

        def cb(granted, err):           # must return None (void completion handler)
            state["granted"] = bool(granted)
            state["err"] = err
            done.set()

        if hasattr(self._store, "requestFullAccessToEventsWithCompletion_"):
            self._store.requestFullAccessToEventsWithCompletion_(cb)
        else:                            # macOS < 14
            self._store.requestAccessToEntityType_completion_(EKEntityTypeEvent, cb)
        if not done.wait(30):
            raise SystemExit("timed out waiting for Calendar access")
        if not state.get("granted"):
            raise SystemExit(f"Calendar access denied ({state.get('err')}). "
                             "Grant it in System Settings -> Privacy & Security -> Calendars.")

    def _calendars(self):
        cals = self._store.calendarsForEntityType_(EKEntityTypeEvent) or []
        if not self._filter:
            return list(cals)
        keep = [c for c in cals
                if self._filter in c.title().lower()
                or (c.source() and self._filter in c.source().title().lower())]
        if not keep:
            raise SystemExit(f"no calendar matches {self._filter!r}; "
                             "run --list-calendars to see names")
        return keep

    def list(self):
        for c in self._store.calendarsForEntityType_(EKEntityTypeEvent) or []:
            src = c.source().title() if c.source() else "?"
            print(f"  [{src}] {c.title()}")

    def upcoming(self) -> list[tuple[datetime, str]]:
        """[(start_utc, title), ...] for timed events in the lookahead window."""
        # EventKit serves a local cache; nudge macOS to pull recent calendar
        # changes so a freshly-added/moved meeting shows up within a poll or two.
        self._store.refreshSourcesIfNecessary()
        start = NSDate.date()
        end = NSDate.dateWithTimeIntervalSinceNow_(LOOKAHEAD)
        pred = self._store.predicateForEventsWithStartDate_endDate_calendars_(
            start, end, self._calendars())
        out = []
        for ev in self._store.eventsMatchingPredicate_(pred) or []:
            if ev.isAllDay():
                continue
            ts = ev.startDate().timeIntervalSince1970()
            out.append((datetime.fromtimestamp(ts, tz=timezone.utc),
                        str(ev.title() or "(no title)")))
        out.sort(key=lambda x: x[0])
        return out

    def next_meeting(self) -> tuple[datetime, str] | None:
        now = datetime.now(timezone.utc)
        for start, title in self.upcoming():
            if start > now:
                return start, title
        return None

    def still_scheduled(self, start: datetime, title: str) -> bool:
        """Did this meeting (same title, start within 60s) survive a re-read?"""
        try:
            for s, t in self.upcoming():
                if t == title and abs((s - start).total_seconds()) < 60:
                    return True
        except Exception as e:
            log.warning("calendar re-check failed (%s); keeping countdown", e)
            return True
        return False


# ── lamp helpers ───────────────────────────────────────────────────────────
async def _power(mesh, targets, on):
    for t in targets:
        await mesh.set_power(t, on, confirm=False)


async def _color(mesh, targets, name):
    for t in targets:
        await mesh.set_color(t, name, confirm=False)


async def _flash_hsl(mesh, targets, lightness):
    for t in targets:
        await mesh.set_hsl(t, hue=RED_HUE, saturation=0xFFFF,
                           lightness=lightness, confirm=False)


# ── countdown ────────────────────────────────────────────────────────────────
async def run_countdown(cal, targets, start, title, dry_run):
    """Drive the lamps from now (already inside T-10) until the meeting starts."""
    label = f"{title!r} at {start.astimezone():%H:%M}"
    log.info("countdown begins for %s", label)

    mesh = None
    if not dry_run:
        mesh = OlightMesh(HOME)
        await mesh.connect()
    try:
        phase = None
        blink_on = True
        last_check = datetime.now(timezone.utc)
        while True:
            now = datetime.now(timezone.utc)
            remaining = (start - now).total_seconds()

            if remaining <= 0:
                log.info("meeting started — lights off")
                if mesh:
                    await _power(mesh, targets, False)
                return

            if (now - last_check).total_seconds() >= POLL:
                last_check = now
                if not cal.still_scheduled(start, title):
                    log.info("%s vanished/moved — lights off, re-scanning", label)
                    if mesh:
                        await _power(mesh, targets, False)
                    return

            new_phase = ("flash" if remaining <= FLASH_AT else
                         "red" if remaining <= RED_AT else "blue")

            if new_phase != phase:
                log.info("T-%4.1f min -> %s", remaining / 60, new_phase.upper())
                phase = new_phase
                if not dry_run:
                    if phase == "blue":
                        await _power(mesh, targets, True)
                        await _color(mesh, targets, "blue")
                    elif phase == "red":
                        await _color(mesh, targets, "red")

            if phase == "flash":
                if not dry_run:
                    await _flash_hsl(mesh, targets, L_ON if blink_on else L_OFF)
                blink_on = not blink_on
                await asyncio.sleep(BLINK)
            else:
                boundary = RED_AT if phase == "blue" else FLASH_AT
                await asyncio.sleep(max(1, min(5, remaining - boundary + 0.1)))
    finally:
        if mesh:
            await mesh.disconnect()


# ── main loop ────────────────────────────────────────────────────────────────
async def main():
    ap = argparse.ArgumentParser(description="Olight color countdown to your next meeting")
    ap.add_argument("--calendar", default=None,
                    help="only watch calendars whose name/account matches this text")
    ap.add_argument("--targets", default="all",
                    help="comma-separated device names, or 'all' (default: all)")
    ap.add_argument("--list-calendars", action="store_true",
                    help="print the calendars EventKit can read, then exit")
    ap.add_argument("--dry-run", action="store_true",
                    help="log the countdown phases but don't touch the lamps")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        datefmt="%H:%M:%S")

    cal = Calendar(args.calendar)
    if args.list_calendars:
        cal.list()
        return

    known = [d.name for d in HOME.devices]
    if args.targets.strip().lower() == "all":
        targets = known
    else:
        targets = [t.strip() for t in args.targets.split(",") if t.strip()]
        bad = [t for t in targets if t not in known]
        if bad:
            raise SystemExit(f"unknown target(s) {bad}; known: {', '.join(known)}")
    log.info("watching calendar; targets: %s", ", ".join(targets))

    while True:
        try:
            nm = cal.next_meeting()
        except Exception as e:
            log.warning("calendar read failed (%s); retrying in %ds", e, POLL)
            await asyncio.sleep(POLL)
            continue

        if nm is None:
            log.info("no upcoming meetings in the next 24h; sleeping")
            await asyncio.sleep(POLL)
            continue

        start, title = nm
        lead = (start - datetime.now(timezone.utc)).total_seconds()
        if lead > BLUE_AT:
            nap = min(POLL, lead - BLUE_AT)
            log.info("next: %r at %s (in %.1f min) — sleeping %.0fs",
                     title, start.astimezone().strftime("%H:%M"), lead / 60, nap)
            await asyncio.sleep(nap)
            continue

        try:
            await run_countdown(cal, targets, start, title, args.dry_run)
        except Exception as e:
            log.error("countdown error (%s); recovering", e)
            await asyncio.sleep(5)


if __name__ == "__main__":
    asyncio.run(main())

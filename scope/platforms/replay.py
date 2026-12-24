"""Offline services for tests and documentation. Never bundled with the app."""

import sqlite3

import browserlink


def open_history(folder):
    # Keep synthetic data separate even if a caller passes a live history folder.
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "replay.sqlite"
    return path, sqlite3.connect(path, check_same_thread=False, timeout=3)


def browser(folder):
    return browserlink.History()


def inspect_process(pid, started):
    raise ValueError("Process inspection is unavailable during replay.")


def app_version(process):
    return None


def routes():
    raise ValueError("Tracing is unavailable during replay.")


def analyze(path):
    raise ValueError("Packet import is unavailable during replay.")


def tools():
    return {"wireshark": False, "zeek": False}

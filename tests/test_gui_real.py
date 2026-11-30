"""Builds the real Tk window (runs on Windows CI, where a display exists)."""
import os

import pytest

tkinter = pytest.importorskip("tkinter")


@pytest.mark.skipif(getattr(tkinter, "_FAKE", False) or os.name != "nt", reason="needs real Tk on Windows")
def test_real_window_builds_every_page():
    from makcleaner.app import App
    app = App()
    try:
        for key in app.pages:
            app.show(key)
            app.root.update()
    finally:
        app.root.destroy()

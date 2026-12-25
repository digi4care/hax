#!/usr/bin/env python3
from __future__ import annotations
from pathlib import Path
from typing import Any
import os

def install_fake_browser(fake: Any, bin_dir: Path, identity_selector=None) -> dict[str, str]:
    # delegate to fake_codex module implementation
    import fake_codex
    return fake_codex.install_fake_browser(fake, bin_dir, identity_selector)

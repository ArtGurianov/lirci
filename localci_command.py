"""Installed command entry point for LIRCI."""

import os

from localci.__main__ import main as run


def main():
    """Apply the same private file defaults as python -m localci."""
    os.umask(0o077)
    return run(prog="lirci")

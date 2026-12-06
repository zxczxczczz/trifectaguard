"""Stderr-only structured logger for TrifectaGuard.

Phase 2 invariant: packages/core MUST NEVER write to stdout (no print()),
so stdio JSON-RPC proxying cannot be corrupted.
"""

from __future__ import annotations

import logging
import os
import sys


def get_stderr_logger(name: str) -> logging.Logger:
    """Return a logger bound exclusively to sys.stderr."""
    logger = logging.getLogger(name)
    level_name = os.getenv("TG_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logger.setLevel(level)

    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s %(levelname)s [%(name)s] %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%SZ",
            )
        )
        logger.addHandler(handler)
        logger.propagate = False

    return logger

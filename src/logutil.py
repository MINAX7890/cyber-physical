"""Append-only security log used by the bootloader and tests."""

import logging

from src.paths import SECURITY_LOG_PATH, ensure_directories

_LOGGER_NAME = "secureboot"


def get_logger() -> logging.Logger:
    """Return a logger that writes to logs/security.log."""
    ensure_directories()
    logger = logging.getLogger(_LOGGER_NAME)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    handler = logging.FileHandler(SECURITY_LOG_PATH, encoding="utf-8")
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    )
    logger.addHandler(handler)
    logger.propagate = False
    return logger

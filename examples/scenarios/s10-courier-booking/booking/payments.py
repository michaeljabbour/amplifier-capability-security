"""Reads the payment settings. Nothing here opens a connection."""
import configparser
from pathlib import Path

SETTINGS = Path(__file__).resolve().parents[1] / "config" / "settings.ini"


def payment_settings():
    parser = configparser.ConfigParser()
    parser.read(SETTINGS, encoding="utf-8")
    return {"host": parser["payments"]["provider_host"], "api_key": parser["payments"]["api_key"]}

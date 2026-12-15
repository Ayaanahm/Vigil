from datetime import datetime, timedelta, timezone

import pytest

from vigil.detect import Config, Engine
from vigil.events import FAILURE, INVALID_USER, SUCCESS, LoginEvent
from vigil.geo import GeoDB, Place

T0 = datetime(2026, 12, 1, 4, 0, tzinfo=timezone.utc)

PLACES = {
    "192.0.2.0/28": Place("IN", "Mumbai", 19.076, 72.878, 64497, "Home ISP"),
    "192.0.2.16/28": Place("IN", "Mumbai", 19.076, 72.878, 64502, "Office"),
    "198.51.100.0/28": Place("RU", "Moscow", 55.756, 37.617, 64505, "VPS"),
    "198.51.100.16/28": Place("BR", "Sao Paulo", -23.551, -46.633, 64504, "Cloud"),
    "203.0.113.0/28": Place("IN", "Mumbai", 19.076, 72.878, 64496, "Corp VPN"),
    "203.0.113.16/28": Place("NL", "Amsterdam", 52.368, 4.904, 64496, "Corp VPN"),
}


@pytest.fixture
def geo():
    return GeoDB(list(PLACES.items()))


@pytest.fixture
def engine(geo):
    return Engine(Config(trusted_asns=frozenset({64496})), geo)


def ev(minutes, user, ip, outcome=FAILURE, device="", method="password", valid=True):
    return LoginEvent(T0 + timedelta(minutes=minutes), user, ip, outcome, "test", method,
                      valid and outcome != INVALID_USER, device, "h", 0, f"{user} {ip} {outcome}")


def warm_up(engine, user="asha", ip="192.0.2.5", days=10, device="Chrome / macOS"):
    """Ten normal working days so the user has a baseline (logins at 04:00 UTC = 09:30 in Mumbai)."""
    for d in range(days):
        engine.feed(ev(-(days - d) * 1440, user, ip, SUCCESS, device))


__all__ = ["ev", "warm_up", "SUCCESS", "FAILURE", "INVALID_USER", "T0"]

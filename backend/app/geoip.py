"""Local MaxMind GeoLite2 enrichment with an LRU cache.

No observed IP is ever sent to a third-party service.  If the databases are
missing, enrichment returns an explicit unknown location and ingestion
continues normally.
"""

from __future__ import annotations

import ipaddress
import logging
import threading
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional, Tuple

try:  # optional at import time; installed with backend requirements
    import pycountry
except ImportError:  # pragma: no cover
    pycountry = None  # type: ignore

logger = logging.getLogger(__name__)

try:
    import geoip2.database
    import geoip2.errors
except ImportError:  # pragma: no cover
    geoip2 = None  # type: ignore


UNKNOWN_GEO: Dict[str, object] = {
    "country_code": "XX",
    "iso_numeric": "",
    "country_name": "Unknown",
    "city": "Unknown",
    "latitude": 0.0,
    "longitude": 0.0,
    "asn": "",
    "isp": "",
    "organization": "",
    "has_location": False,
}


@dataclass
class GeoIPStatus:
    country: bool = False
    city: bool = False
    asn: bool = False
    last_update: Optional[str] = None
    age_seconds: Optional[int] = None

    @property
    def available(self) -> bool:
        return self.country or self.city

    def as_dict(self) -> Dict[str, object]:
        return {
            "available": self.available,
            "country_database": self.country,
            "city_database": self.city,
            "asn_database": self.asn,
            "last_update": self.last_update,
            "age_seconds": self.age_seconds,
        }


class GeoIPService:
    def __init__(self, directory: Path, enabled: bool = True, cache_size: int = 8192) -> None:
        self.directory = Path(directory)
        self.enabled = enabled
        self.cache_size = cache_size
        self._cache: "OrderedDict[str, Dict[str, object]]" = OrderedDict()
        self._lock = threading.RLock()
        self._reader_lock = threading.RLock()
        self._country_reader = None
        self._city_reader = None
        self._asn_reader = None
        self.status = GeoIPStatus()

    def _update_age(self) -> None:
        stamp = self.directory / ".last-update"
        parsed: Optional[datetime] = None
        try:
            text = stamp.read_text(encoding="utf-8").strip()
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except (OSError, ValueError):
            candidates = list(self.directory.glob("*.mmdb"))
            if candidates:
                try:
                    parsed = datetime.fromtimestamp(
                        max(path.stat().st_mtime for path in candidates), tz=timezone.utc
                    )
                except OSError:
                    parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            self.status.last_update = parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            self.status.age_seconds = max(
                0, int((datetime.now(timezone.utc) - parsed).total_seconds())
            )

    def _open_locked(self) -> None:
        self.status = GeoIPStatus()
        self._update_age()
        if not self.enabled:
            logger.info("GeoIP enrichment disabled by configuration")
            return
        if geoip2 is None:
            logger.warning("geoip2 package is not installed; geolocation unavailable")
            return
        candidates = {
            "country": ["GeoLite2-Country.mmdb"],
            "city": ["GeoLite2-City.mmdb"],
            "asn": ["GeoLite2-ASN.mmdb"],
        }
        for kind, names in candidates.items():
            for name in names:
                path = self.directory / name
                if not path.exists():
                    continue
                try:
                    reader = geoip2.database.Reader(str(path))
                except Exception as exc:  # noqa: BLE001 - corrupt DB must not stop ingestion
                    logger.error("Unable to open GeoIP %s database: %s", kind, exc)
                    continue
                if kind == "country":
                    self._country_reader = reader
                    self.status.country = True
                elif kind == "city":
                    self._city_reader = reader
                    self.status.city = True
                else:
                    self._asn_reader = reader
                    self.status.asn = True
                break
        self._update_age()
        if self.status.available:
            logger.info(
                "GeoIP databases loaded (country=%s city=%s asn=%s)",
                self.status.country,
                self.status.city,
                self.status.asn,
            )
        else:
            logger.warning(
                "GeoIP databases not found in %s; events will continue without geolocation",
                self.directory,
            )

    def open(self) -> None:
        with self._reader_lock:
            self._open_locked()

    def reload(self) -> None:
        with self._reader_lock:
            for reader in (self._country_reader, self._city_reader, self._asn_reader):
                if reader is not None:
                    try:
                        reader.close()
                    except Exception:  # noqa: BLE001
                        pass
            self._country_reader = None
            self._city_reader = None
            self._asn_reader = None
            with self._lock:
                self._cache.clear()
            self._open_locked()

    def file_signature(self) -> tuple:
        signature = []
        for name in ("GeoLite2-Country.mmdb", "GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"):
            path = self.directory / name
            try:
                stat = path.stat()
                signature.append((name, stat.st_mtime_ns, stat.st_size))
            except OSError:
                signature.append((name, None, None))
        return tuple(signature)

    def close(self) -> None:
        with self._reader_lock:
            for reader in (self._country_reader, self._city_reader, self._asn_reader):
                if reader is not None:
                    try:
                        reader.close()
                    except Exception:  # noqa: BLE001
                        pass
            self._country_reader = None
            self._city_reader = None
            self._asn_reader = None

    @staticmethod
    def _iso_numeric(alpha2: str) -> str:
        if not alpha2 or pycountry is None:
            return ""
        try:
            country = pycountry.countries.get(alpha_2=alpha2.upper())
            return getattr(country, "numeric", "") if country else ""
        except (KeyError, LookupError):
            return ""

    @staticmethod
    def _public_ip(address: str) -> Optional[ipaddress._BaseAddress]:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
            or (ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"))
        ):
            return None
        return ip

    def _lookup_uncached(self, address: str) -> Dict[str, object]:
        geo = dict(UNKNOWN_GEO)
        ip = self._public_ip(address)
        if ip is None:
            return geo
        if self._city_reader is None and self._country_reader is None and self._asn_reader is None:
            return geo
        try:
            city = self._city_reader.city(address) if self._city_reader else None
            country = self._country_reader.country(address) if self._country_reader else None
        except (geoip2.errors.AddressNotFoundError, ValueError):
            return geo
        except Exception as exc:  # noqa: BLE001
            logger.debug("GeoIP lookup failed for %s: %s", address, exc)
            return geo

        country_record = (city.country if city else None) or (country.country if country else None)
        alpha2 = getattr(country_record, "iso_code", None) if country_record else None
        if not alpha2:
            return geo
        geo["country_code"] = alpha2.upper()
        geo["iso_numeric"] = self._iso_numeric(alpha2)
        geo["country_name"] = (
            getattr(country_record, "name", None) or alpha2.upper()
        )
        if city is not None:
            geo["city"] = getattr(city.city, "name", None) or "Unknown"
            location = getattr(city, "location", None)
            latitude = getattr(location, "latitude", None)
            longitude = getattr(location, "longitude", None)
            if latitude is not None and longitude is not None:
                geo["latitude"] = float(latitude)
                geo["longitude"] = float(longitude)
                geo["has_location"] = True
        if self._asn_reader is not None:
            try:
                asn = self._asn_reader.asn(address)
                number = getattr(asn, "autonomous_system_number", None)
                org = getattr(asn, "autonomous_system_organization", None) or ""
                if number:
                    geo["asn"] = f"AS{number}"
                geo["organization"] = org
                geo["isp"] = org
            except (geoip2.errors.AddressNotFoundError, ValueError):
                pass
            except Exception as exc:  # noqa: BLE001
                logger.debug("GeoIP ASN lookup failed for %s: %s", address, exc)
        return geo

    def lookup(self, address: str) -> Dict[str, object]:
        key = (address or "").strip()
        if not key:
            return dict(UNKNOWN_GEO)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                return dict(cached)
        with self._reader_lock:
            result = self._lookup_uncached(key)
        with self._lock:
            self._cache[key] = result
            self._cache.move_to_end(key)
            while len(self._cache) > self.cache_size:
                self._cache.popitem(last=False)
        return dict(result)

    def as_location(self, address: str) -> Tuple[Dict[str, object], Dict[str, object]]:
        """Return (event columns, API GeoLocation payload)."""
        geo = self.lookup(address)
        api = {
            "countryCode": geo["country_code"],
            "isoNumeric": geo["iso_numeric"],
            "countryName": geo["country_name"],
            "city": geo["city"],
            "latitude": geo["latitude"],
            "longitude": geo["longitude"],
            "isApproximate": True,
            "hasLocation": geo["has_location"],
        }
        columns = {
            "country_code": geo["country_code"],
            "iso_numeric": geo["iso_numeric"],
            "country_name": geo["country_name"],
            "city": geo["city"],
            "latitude": geo["latitude"],
            "longitude": geo["longitude"],
            "asn": geo["asn"],
            "isp": geo["isp"],
            "organization": geo["organization"],
        }
        return columns, api

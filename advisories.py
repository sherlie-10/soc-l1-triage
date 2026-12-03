"""Read the fixed CISA catalog source and retain recent advisory metadata."""
import json
import re

import httpx

FEED_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
MAX_BYTES = 5_000_000


def fetch_advisories():
    with httpx.stream("GET", FEED_URL, timeout=8, follow_redirects=False) as response:
        response.raise_for_status()
        data = bytearray()
        for chunk in response.iter_bytes():
            data.extend(chunk)
            if len(data) > MAX_BYTES:
                raise ValueError("Catalog exceeds size limit")
    raw = json.loads(data)
    if not isinstance(raw, dict) or not isinstance(raw.get("vulnerabilities"), list):
        raise ValueError("Unexpected catalog format")
    rows = {}
    for item in raw["vulnerabilities"]:
        if not isinstance(item, dict):
            continue
        keys = ("cveID", "vulnerabilityName", "vendorProject", "product", "dateAdded")
        values = tuple(item.get(key) for key in keys)
        if not all(isinstance(value, str) and 0 < len(value) <= 300 for value in values):
            continue
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", values[0]):
            continue
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", values[-1]):
            continue
        rows[values[0]] = values
    if not rows:
        raise ValueError("No usable advisories in catalog")
    return sorted(rows.values(), key=lambda row: (row[-1], row[0]), reverse=True)[:25]

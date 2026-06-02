#!/usr/bin/env python3
"""Load and test the Google Safe Browsing API key from the environment."""

from __future__ import annotations

import json
import os
from pathlib import Path
import urllib.error
import urllib.request


KEY_NAME = "GSB_API_KEY"
GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
TEST_URL = "https://testsafebrowsing.appspot.com/s/malware.html"


def load_dotenv(path: Path = Path(".env")) -> None:
    if not path.exists():
        return

    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        name, value = line.split("=", 1)
        name = name.strip()
        value = value.strip().strip('"').strip("'")
        if name and name not in os.environ:
            os.environ[name] = value


def mask_secret(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}...{secret[-4:]}"


def test_gsb_api(api_key: str) -> bool:
    payload = {
        "client": {
            "clientId": "scamcompass",
            "clientVersion": "0.1",
        },
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": TEST_URL}],
        },
    }
    request = urllib.request.Request(
        f"{GSB_ENDPOINT}?key={api_key}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        message = exc.read().decode("utf-8", errors="replace")
        print(f"API request failed: HTTP {exc.code}")
        print(message)
        return False
    except urllib.error.URLError as exc:
        print(f"API request failed: {exc.reason}")
        return False

    matches = result.get("matches", [])
    if matches:
        print("API connected successfully.")
        print(f"Test URL was detected as: {matches[0].get('threatType')}")
        return True

    print("API responded, but the test URL was not detected.")
    return False


def main() -> None:
    load_dotenv()

    api_key = os.environ.get(KEY_NAME, "").strip()
    if not api_key:
        print(f"{KEY_NAME} is not set.")
        return

    print(f"{KEY_NAME} loaded: {mask_secret(api_key)}")
    test_gsb_api(api_key)


if __name__ == "__main__":
    main()

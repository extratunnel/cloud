# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
"""Seal a sample sentence with /v1/redact, then restore it with /v1/reidentify."""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request


def post(url, key, body):
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
            "User-Agent": "extratunnel-example/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        sys.exit(f"API error {error.code}: {error.read().decode(errors='replace')}")
    except urllib.error.URLError as error:
        sys.exit(f"Could not reach {url}: {error.reason}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="https://api.extratunnel.ai", help="API address (default: %(default)s)")
    base = parser.parse_args().base_url.rstrip("/")
    key = os.environ.get("EXTRATUNNEL_KEY")
    if not key:
        sys.exit("Set EXTRATUNNEL_KEY to your API key (et_live_...).")

    original = "Patient Alex Morgan, MRN 00482211, call +1 (415) 555-0172"
    sealed = post(f"{base}/v1/redact", key, {"text": original})
    print("Original:  ", original)
    print("Model sees:", sealed["text"])
    if not sealed["session"]:
        sys.exit("No session returned: the policy sealed nothing reversibly.")

    answer = f"Summary for {sealed['text']}"  # pretend a model wrote this
    back = post(f"{base}/v1/reidentify", key, {"text": answer, "session": sealed["session"]["id"]})
    print("Restored:  ", back["text"])


if __name__ == "__main__":
    main()

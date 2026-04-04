import warnings
from datetime import datetime, timezone

warnings.filterwarnings(
    "ignore",
    message="urllib3 v2 only supports OpenSSL",
    category=Warning,
)

import requests

url = "https://api.elections.kalshi.com/trade-api/v2/markets"
params = {"series_ticker": "KXBTC15M", "status": "open"}


def first_present(obj, keys, default="N/A"):
    for key in keys:
        value = obj.get(key)
        if value is not None:
            return value
    return default


with requests.Session() as session:
    # Ignore potentially broken HTTPS proxy env vars for this direct API call.
    session.trust_env = False
    try:
        response = session.get(url, params=params, timeout=10)
        response.raise_for_status()
        resp = response.json()
    except requests.RequestException as exc:
        raise SystemExit(f"Request failed: {exc}")

markets = resp.get("markets", [])
timestamp = datetime.now(timezone.utc).isoformat()

print(f"Timestamp (UTC): {timestamp}")

if not markets:
    print("No open markets found.")

for market in markets:
    percentage = first_present(
        market,
        ["percentage", "percent", "probability", "yes_sub_title", "subtitle"],
    )
    strike_price = first_present(
        market,
        ["strike_price", "strike", "target_price", "floor_strike", "cap_strike"],
    )
    yes_price = first_present(market, ["yes_ask_dollars", "yes_bid_dollars"])
    no_price = first_present(market, ["no_ask_dollars", "no_bid_dollars"])

    print(
        f"{market.get('ticker', 'unknown')}: "
        f"percentage={percentage}, strike_price={strike_price}, "
        f"yes_price={yes_price}, no_price={no_price}"
    )
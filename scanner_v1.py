import time
import warnings
from datetime import datetime, timezone
from typing import Any, Optional

import requests

warnings.filterwarnings(
    "ignore",
    message="urllib3 v2 only supports OpenSSL",
    category=Warning,
)

API_URL = "https://api.elections.kalshi.com/trade-api/v2/markets"
SERIES_TICKER = "KXBTC15M"
PRICE_THRESHOLD = 0.70
POLL_INTERVAL_SECONDS = 15
REQUEST_TIMEOUT_SECONDS = 10


def first_present(obj: dict[str, Any], keys: list[str]) -> Any:
    for key in keys:
        value = obj.get(key)
        if value is not None:
            return value
    return None


def to_float(value: Any) -> Optional[float]:
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def scan_once(session: requests.Session) -> None:
    params = {"series_ticker": SERIES_TICKER, "status": "open"}
    response = session.get(API_URL, params=params, timeout=REQUEST_TIMEOUT_SECONDS)
    response.raise_for_status()
    payload = response.json()
    markets = payload.get("markets", [])

    timestamp = datetime.now(timezone.utc).isoformat()
    print(f"\n[{timestamp}] Checked {len(markets)} open markets")

    flagged = 0
    for market in markets:
        yes_price = to_float(first_present(market, ["yes_ask_dollars", "yes_bid_dollars"]))
        no_price = to_float(first_present(market, ["no_ask_dollars", "no_bid_dollars"]))

        yes_hit = yes_price is not None and yes_price >= PRICE_THRESHOLD
        no_hit = no_price is not None and no_price >= PRICE_THRESHOLD
        if not (yes_hit or no_hit):
            continue

        flagged += 1
        ticker = market.get("ticker", "unknown")
        print(
            f"ALERT {ticker}: "
            f"yes_price={yes_price if yes_price is not None else 'N/A'}, "
            f"no_price={no_price if no_price is not None else 'N/A'}"
        )

    if flagged == 0:
        print(f"No yes/no prices >= ${PRICE_THRESHOLD:.2f} this cycle.")


def main() -> None:
    print(
        f"Starting scanner for series={SERIES_TICKER}, "
        f"threshold=${PRICE_THRESHOLD:.2f}, interval={POLL_INTERVAL_SECONDS}s"
    )

    with requests.Session() as session:
        session.trust_env = False
        while True:
            try:
                scan_once(session)
            except requests.RequestException as exc:
                print(f"Request failed: {exc}")
            except Exception as exc:  # Keep loop alive on unexpected parse errors.
                print(f"Unexpected error: {exc}")

            time.sleep(POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    main()

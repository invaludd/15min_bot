import asyncio
import base64
import json
import os
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from scanner import EXPIRY_ALERT_THRESHOLD_SECONDS, run_stream, seconds_to_next_expiry
from telegram_bot import send_signal

ORDER_PATH = "/trade-api/v2/portfolio/orders"
ORDER_URL = f"https://api.elections.kalshi.com{ORDER_PATH}"

KALSHI_KEY_ID = os.getenv("KALSHI_ACCESS_KEY")
KALSHI_PRIVATE_KEY_PATH = os.getenv("KALSHI_PRIVATE_KEY_PATH")

TARGET_MARKET_TICKER = os.getenv("TARGET_MARKET_TICKER", "").strip()
CONTRACT_COUNT = int(os.getenv("TRADE_CONTRACT_COUNT", "3"))
MAX_PRICE_CENTS = int(os.getenv("TRADE_MAX_PRICE_CENTS", "96"))
TRADE_COOLDOWN_SECONDS = float(os.getenv("TRADE_COOLDOWN_SECONDS", "60"))
WINDOW_SECONDS = int(os.getenv("TRADE_WINDOW_SECONDS", "900"))


def load_private_key(path: str) -> Any:
    key_bytes = Path(path).read_bytes()
    return serialization.load_pem_private_key(key_bytes, password=None)


def sign_pss_text(private_key: Any, text: str) -> str:
    signature = private_key.sign(
        text.encode("utf-8"),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.DIGEST_LENGTH,
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode("utf-8")


def create_rest_headers(private_key: Any, method: str, path: str) -> dict[str, str]:
    timestamp = str(int(time.time() * 1000))
    signature = sign_pss_text(private_key, f"{timestamp}{method.upper()}{path}")
    return {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "KALSHI-ACCESS-KEY": KALSHI_KEY_ID or "",
        "KALSHI-ACCESS-SIGNATURE": signature,
        "KALSHI-ACCESS-TIMESTAMP": timestamp,
    }


def clamp_price_cents(price: float) -> int:
    derived = int(round(price * 100))
    return max(1, min(MAX_PRICE_CENTS, derived))


class Trader:
    def __init__(self, private_key: Any) -> None:
        self.private_key = private_key
        self.last_buy_at_by_market_side: dict[str, float] = {}
        self.position_count_by_market_side: dict[str, int] = {}
        self.fixed_target_ticker = TARGET_MARKET_TICKER
        self.active_window_index: Optional[int] = None
        self.active_window_ticker = self.fixed_target_ticker or None

    def _position_key(self, ticker: str, side: str) -> str:
        return f"{ticker}|{side}"

    def _window_index_now(self) -> int:
        return int(time.time() // WINDOW_SECONDS)

    def _resolve_target_ticker(self, incoming_ticker: str) -> bool:
        if self.fixed_target_ticker:
            return incoming_ticker == self.fixed_target_ticker

        window_index = self._window_index_now()
        if self.active_window_index != window_index:
            self.active_window_index = window_index
            self.active_window_ticker = None

        if self.active_window_ticker is None:
            self.active_window_ticker = incoming_ticker
            message = (
                f"AUTO TARGET SELECTED: {incoming_ticker} "
                f"(window={window_index}, seconds={WINDOW_SECONDS})"
            )
            print(message)
            asyncio.get_running_loop().create_task(send_signal(message))
            return True

        return incoming_ticker == self.active_window_ticker

    async def on_signal(self, signal: dict[str, Any]) -> None:
        ticker = str(signal.get("ticker", ""))
        state = str(signal.get("state", ""))
        side = str(signal.get("side", "")).lower()
        price = signal.get("price")
        seconds_until_expiry_value = signal.get("seconds_until_expiry")

        if state not in {"in_range", "out_of_range"}:
            return
        if not self._resolve_target_ticker(ticker):
            return
        if side not in {"yes", "no"}:
            return
        if not isinstance(price, (int, float)):
            return

        # Hard safety gate: never place trades outside scanner's expiry alert window.
        if isinstance(seconds_until_expiry_value, (int, float)):
            seconds_until_expiry = float(seconds_until_expiry_value)
        else:
            seconds_until_expiry = seconds_to_next_expiry()
        if seconds_until_expiry > EXPIRY_ALERT_THRESHOLD_SECONDS:
            return

        position_key = self._position_key(ticker, side)
        open_count = self.position_count_by_market_side.get(position_key, 0)

        if state == "in_range":
            now = time.time()
            last_buy_time = self.last_buy_at_by_market_side.get(position_key, 0.0)
            if now - last_buy_time < TRADE_COOLDOWN_SECONDS:
                return
            action = "buy"
            count = CONTRACT_COUNT
        else:
            if open_count <= 0:
                return
            action = "sell"
            count = open_count

        order_payload = {
            "ticker": ticker,
            "client_order_id": f"cursor-{uuid.uuid4()}",
            "type": "limit",
            "action": action,
            "side": side,
            "count": count,
            f"{side}_price": clamp_price_cents(float(price)),
        }
        order_ok = await asyncio.to_thread(self.place_order, order_payload)
        if not order_ok:
            return

        if action == "buy":
            self.last_buy_at_by_market_side[position_key] = time.time()
            self.position_count_by_market_side[position_key] = open_count + count
        else:
            self.position_count_by_market_side[position_key] = max(0, open_count - count)

    def place_order(self, payload: dict[str, Any]) -> bool:
        headers = create_rest_headers(self.private_key, "POST", ORDER_PATH)
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(
                ORDER_URL,
                headers=headers,
                data=json.dumps(payload),
                timeout=10,
            )

        if response.ok:
            message = (
                f"TRADE PLACED: {payload['action']} {payload['ticker']} "
                f"{payload['side']} x{payload['count']}"
            )
            print(message)
            try:
                asyncio.get_running_loop().create_task(send_signal(message))
            except RuntimeError:
                pass
            return True

        error_message = (
            f"TRADE FAILED: status={response.status_code}, "
            f"action={payload['action']}, ticker={payload['ticker']}, "
            f"side={payload['side']}, body={response.text}"
        )
        print(error_message)
        try:
            asyncio.get_running_loop().create_task(send_signal(error_message))
        except RuntimeError:
            pass
        return False


async def main() -> None:
    if not KALSHI_KEY_ID or not KALSHI_PRIVATE_KEY_PATH:
        raise RuntimeError("Set KALSHI_ACCESS_KEY and KALSHI_PRIVATE_KEY_PATH before trading.")

    private_key = load_private_key(KALSHI_PRIVATE_KEY_PATH)
    trader = Trader(private_key)
    await run_stream(signal_handler=trader.on_signal)


if __name__ == "__main__":
    asyncio.run(main())

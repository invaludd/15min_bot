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
POSITIONS_PATH = "/trade-api/v2/portfolio/positions"
POSITIONS_URL = f"https://api.elections.kalshi.com{POSITIONS_PATH}"

KALSHI_KEY_ID = os.getenv("KALSHI_ACCESS_KEY")
KALSHI_PRIVATE_KEY_PATH = os.getenv("KALSHI_PRIVATE_KEY_PATH")

TARGET_MARKET_TICKER = os.getenv("TARGET_MARKET_TICKER", "").strip()
CONTRACT_COUNT = int(os.getenv("TRADE_CONTRACT_COUNT", "3"))
MAX_PRICE_CENTS = int(os.getenv("TRADE_MAX_PRICE_CENTS", "96"))
TRADE_COOLDOWN_SECONDS = float(os.getenv("TRADE_COOLDOWN_SECONDS", "60"))
WINDOW_SECONDS = int(os.getenv("TRADE_WINDOW_SECONDS", "900"))
EXIT_RETRY_SECONDS = float(os.getenv("EXIT_RETRY_SECONDS", "5"))
FORCE_EXIT_PRICE_THRESHOLD = float(os.getenv("FORCE_EXIT_PRICE_THRESHOLD", "0.98"))
OPEN_ORDER_PRICE_CENTS = int(os.getenv("OPEN_ORDER_PRICE_CENTS", "70"))
OPEN_ORDER_SIDE = os.getenv("OPEN_ORDER_SIDE", "no").strip().lower()
EXIT_AGGRESSIVE_PRICE_CENTS = int(os.getenv("EXIT_AGGRESSIVE_PRICE_CENTS", "1"))
ENABLE_MARKET_OPEN_ENTRY = os.getenv("ENABLE_MARKET_OPEN_ENTRY", "false").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}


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
        self.last_price_by_market_side: dict[str, float] = {}
        self.exit_desired_by_market_side: dict[str, bool] = {}
        self.exit_retry_tasks: dict[str, asyncio.Task[None]] = {}
        self.open_order_submitted_tickers: set[str] = set()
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

    def _extract_numeric(self, obj: dict[str, Any], keys: list[str]) -> Optional[int]:
        for key in keys:
            value = obj.get(key)
            if value is None:
                continue
            try:
                return int(float(value))
            except (TypeError, ValueError):
                continue
        return None

    def _position_count_from_payload(self, payload: dict[str, Any], ticker: str, side: str) -> Optional[int]:
        entries = payload.get("market_positions")
        if not isinstance(entries, list):
            entries = payload.get("positions")
        if not isinstance(entries, list):
            return None

        target_ticker = ticker.strip()
        total = 0
        matched = False
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            entry_ticker = entry.get("ticker") or entry.get("market_ticker")
            if str(entry_ticker).strip() != target_ticker:
                continue
            matched = True

            # Prefer explicit side-specific position fields when present.
            if side == "yes":
                yes_count = self._extract_numeric(
                    entry,
                    ["yes_count", "yes_position", "yes_contracts", "position", "count", "contracts"],
                )
                if yes_count is not None:
                    total += max(0, yes_count)
                    continue
            else:
                no_count = self._extract_numeric(
                    entry,
                    ["no_count", "no_position", "no_contracts", "position", "count", "contracts"],
                )
                if no_count is not None and any(
                    key in entry for key in ("no_count", "no_position", "no_contracts")
                ):
                    total += max(0, no_count)
                    continue

            # Fallback for net/signed representations:
            # positive means YES exposure, negative means NO exposure.
            signed_position = self._extract_numeric(
                entry,
                ["position", "net_position", "net_contracts", "contracts", "count"],
            )
            if signed_position is None:
                continue
            if side == "yes":
                total += max(0, signed_position)
            else:
                total += abs(min(0, signed_position))

        if not matched:
            # Do not assume flat when the response shape/ticker mapping is ambiguous.
            return None
        return max(0, total)

    def fetch_position_count(self, ticker: str, side: str) -> Optional[int]:
        headers = create_rest_headers(self.private_key, "GET", POSITIONS_PATH)
        params = {"ticker": ticker}
        try:
            with requests.Session() as session:
                session.trust_env = False
                response = session.get(
                    POSITIONS_URL,
                    headers=headers,
                    params=params,
                    timeout=10,
                )
        except requests.RequestException as exc:
            error_message = (
                f"POSITION FETCH FAILED: exception={exc}, "
                f"ticker={ticker}, side={side}"
            )
            print(error_message)
            try:
                asyncio.get_running_loop().create_task(send_signal(error_message))
            except RuntimeError:
                pass
            return None
        if not response.ok:
            error_message = (
                f"POSITION FETCH FAILED: status={response.status_code}, "
                f"ticker={ticker}, side={side}, body={response.text}"
            )
            print(error_message)
            try:
                asyncio.get_running_loop().create_task(send_signal(error_message))
            except RuntimeError:
                pass
            return None
        try:
            payload = response.json()
        except ValueError:
            return None
        if not isinstance(payload, dict):
            return None
        return self._position_count_from_payload(payload, ticker=ticker, side=side)

    async def sync_position_count(self, ticker: str, side: str) -> int:
        count = await asyncio.to_thread(self.fetch_position_count, ticker, side)
        position_key = self._position_key(ticker, side)
        cached_count = self.position_count_by_market_side.get(position_key, 0)
        if count is None:
            print(
                f"POSITION_SYNC_RESULT ticker={ticker} side={side} "
                f"synced=unknown cached={cached_count} action=keep_cached"
            )
            return self.position_count_by_market_side.get(position_key, 0)
        self.position_count_by_market_side[position_key] = count
        print(
            f"POSITION_SYNC_RESULT ticker={ticker} side={side} "
            f"synced={count} cached_before={cached_count} action=update_cached"
        )
        return count

    async def _ensure_exit_task(self, ticker: str, side: str) -> None:
        position_key = self._position_key(ticker, side)
        existing_task = self.exit_retry_tasks.get(position_key)
        if existing_task is not None and not existing_task.done():
            print(f"EXIT_TASK_ACTIVE ticker={ticker} side={side} status=already_running")
            return
        task = asyncio.create_task(self._exit_retry_loop(ticker=ticker, side=side))
        self.exit_retry_tasks[position_key] = task
        print(f"EXIT_TASK_STARTED ticker={ticker} side={side}")

    async def _exit_retry_loop(self, ticker: str, side: str) -> None:
        position_key = self._position_key(ticker, side)
        try:
            while self.exit_desired_by_market_side.get(position_key, False):
                try:
                    open_count = await self.sync_position_count(ticker, side)
                    cached_count = self.position_count_by_market_side.get(position_key, 0)
                    if open_count <= 0 and cached_count > 0:
                        # Safety fallback if position endpoint parsing/response is temporarily ambiguous.
                        open_count = cached_count
                        print(
                            f"EXIT_ATTEMPT_FALLBACK ticker={ticker} side={side} "
                            f"open_count=0 cached_count={cached_count} using_cached=true"
                        )
                    if open_count <= 0:
                        print(f"EXIT_LOOP_FLAT ticker={ticker} side={side} open_count=0")
                        self.exit_desired_by_market_side[position_key] = False
                        break

                    reference_price = self.last_price_by_market_side.get(position_key, 0.5)
                    exit_price_cents = max(
                        1,
                        min(clamp_price_cents(float(reference_price)), EXIT_AGGRESSIVE_PRICE_CENTS),
                    )
                    order_payload = {
                        "ticker": ticker,
                        "client_order_id": f"cursor-exit-{uuid.uuid4()}",
                        "type": "limit",
                        "action": "sell",
                        "side": side,
                        "count": open_count,
                        f"{side}_price": exit_price_cents,
                    }
                    print(
                        f"EXIT_ATTEMPT ticker={ticker} side={side} "
                        f"count={open_count} limit_cents={exit_price_cents}"
                    )
                    order_ok = await asyncio.to_thread(self.place_order, order_payload)
                    print(
                        f"EXIT_ATTEMPT_RESULT ticker={ticker} side={side} "
                        f"success={order_ok}"
                    )
                except Exception as exc:
                    loop_error_message = (
                        f"EXIT RETRY LOOP ERROR: ticker={ticker}, side={side}, error={exc}"
                    )
                    print(loop_error_message)
                    try:
                        asyncio.get_running_loop().create_task(send_signal(loop_error_message))
                    except RuntimeError:
                        pass
                await asyncio.sleep(EXIT_RETRY_SECONDS)
        finally:
            self.exit_retry_tasks.pop(position_key, None)
            print(f"EXIT_TASK_STOPPED ticker={ticker} side={side}")

    async def on_signal(self, signal: dict[str, Any]) -> None:
        signal_type = str(signal.get("type", "range_state"))
        if signal_type == "market_open":
            if not ENABLE_MARKET_OPEN_ENTRY:
                return
            ticker = str(signal.get("ticker", ""))
            if not ticker:
                return
            if OPEN_ORDER_SIDE not in {"yes", "no"}:
                return
            if not self._resolve_target_ticker(ticker):
                return
            if ticker in self.open_order_submitted_tickers:
                return
            existing_count = await self.sync_position_count(ticker=ticker, side=OPEN_ORDER_SIDE)
            if existing_count > 0:
                self.open_order_submitted_tickers.add(ticker)
                return
            open_order_payload = {
                "ticker": ticker,
                "client_order_id": f"cursor-open-{uuid.uuid4()}",
                "type": "limit",
                "action": "buy",
                "side": OPEN_ORDER_SIDE,
                "count": CONTRACT_COUNT,
                f"{OPEN_ORDER_SIDE}_price": max(1, min(99, OPEN_ORDER_PRICE_CENTS)),
            }
            order_ok = await asyncio.to_thread(self.place_order, open_order_payload)
            if order_ok:
                self.open_order_submitted_tickers.add(ticker)
                position_key = self._position_key(ticker, OPEN_ORDER_SIDE)
                self.position_count_by_market_side[position_key] = (
                    self.position_count_by_market_side.get(position_key, 0) + CONTRACT_COUNT
                )
            return

        ticker = str(signal.get("ticker", ""))
        state = str(signal.get("state", ""))
        side = str(signal.get("side", "")).lower()
        price = signal.get("price")
        seconds_until_expiry_value = signal.get("seconds_until_expiry")

        if state not in {"in_range", "out_of_range"}:
            return
        if side not in {"yes", "no"}:
            return
        position_key = self._position_key(ticker, side)
        has_open_or_exiting = (
            self.position_count_by_market_side.get(position_key, 0) > 0
            or self.exit_desired_by_market_side.get(position_key, False)
        )
        # Allow managing exits for existing positions even if target ticker rotates.
        if state != "out_of_range" and not self._resolve_target_ticker(ticker) and not has_open_or_exiting:
            return
        if not isinstance(price, (int, float)):
            return

        self.last_price_by_market_side[position_key] = float(price)
        should_force_exit = float(price) >= FORCE_EXIT_PRICE_THRESHOLD

        # Hard safety gate for entries: never BUY outside scanner's expiry alert window.
        if isinstance(seconds_until_expiry_value, (int, float)):
            seconds_until_expiry = float(seconds_until_expiry_value)
        else:
            seconds_until_expiry = seconds_to_next_expiry()

        if state == "in_range":
            open_count = await self.sync_position_count(ticker, side)
            if should_force_exit and open_count > 0:
                self.exit_desired_by_market_side[position_key] = True
                force_exit_message = (
                    f"FORCE EXIT TRIGGERED: {ticker} {side} "
                    f"price={float(price):.4f} >= threshold={FORCE_EXIT_PRICE_THRESHOLD:.4f}"
                )
                print(force_exit_message)
                try:
                    asyncio.get_running_loop().create_task(send_signal(force_exit_message))
                except RuntimeError:
                    pass
                await self._ensure_exit_task(ticker=ticker, side=side)
                return
            if seconds_until_expiry > EXPIRY_ALERT_THRESHOLD_SECONDS:
                return
            if self.exit_desired_by_market_side.get(position_key, False):
                await self._ensure_exit_task(ticker=ticker, side=side)
                return
            if open_count > 0:
                return
            now = time.time()
            last_buy_time = self.last_buy_at_by_market_side.get(position_key, 0.0)
            if now - last_buy_time < TRADE_COOLDOWN_SECONDS:
                return
            action = "buy"
            count = CONTRACT_COUNT
        else:
            self.exit_desired_by_market_side[position_key] = True
            print(
                f"EXIT_SIGNAL_RECEIVED ticker={ticker} side={side} "
                f"price={float(price):.4f} reason=out_of_range"
            )
            # Try an immediate exit attempt on the same tick as out-of-range signal.
            cached_count = self.position_count_by_market_side.get(position_key, 0)
            if cached_count > 0:
                immediate_exit_payload = {
                    "ticker": ticker,
                    "client_order_id": f"cursor-exit-immediate-{uuid.uuid4()}",
                    "type": "limit",
                    "action": "sell",
                    "side": side,
                    "count": cached_count,
                    f"{side}_price": max(1, min(99, EXIT_AGGRESSIVE_PRICE_CENTS)),
                }
                print(
                    f"EXIT_IMMEDIATE_ATTEMPT ticker={ticker} side={side} "
                    f"count={cached_count} limit_cents={max(1, min(99, EXIT_AGGRESSIVE_PRICE_CENTS))}"
                )
                immediate_ok = await asyncio.to_thread(self.place_order, immediate_exit_payload)
                print(
                    f"EXIT_IMMEDIATE_RESULT ticker={ticker} side={side} "
                    f"success={immediate_ok}"
                )
            else:
                print(
                    f"EXIT_IMMEDIATE_SKIPPED ticker={ticker} side={side} "
                    "reason=no_cached_position"
                )
            await self._ensure_exit_task(ticker=ticker, side=side)
            return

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

    def place_order(self, payload: dict[str, Any]) -> bool:
        headers = create_rest_headers(self.private_key, "POST", ORDER_PATH)
        try:
            with requests.Session() as session:
                session.trust_env = False
                response = session.post(
                    ORDER_URL,
                    headers=headers,
                    data=json.dumps(payload),
                    timeout=10,
                )
        except requests.RequestException as exc:
            error_message = (
                f"TRADE FAILED: exception={exc}, action={payload['action']}, "
                f"ticker={payload['ticker']}, side={payload['side']}"
            )
            print(error_message)
            try:
                asyncio.get_running_loop().create_task(send_signal(error_message))
            except RuntimeError:
                pass
            return False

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

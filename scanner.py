import asyncio
import base64
import json
import os
import time
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

import requests
import websockets
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from telegram_bot import send_signal

warnings.filterwarnings(
    "ignore",
    message="urllib3 v2 only supports OpenSSL",
    category=Warning,
)

REST_API_URL = "https://api.elections.kalshi.com/trade-api/v2/markets"
WS_URL = "wss://api.elections.kalshi.com/trade-api/ws/v2"
WS_PATH = "/trade-api/ws/v2"
SERIES_TICKER = "KXBTC15M"
IN_RANGE_MIN = 0.70
IN_RANGE_MAX = 0.95
REQUEST_TIMEOUT_SECONDS = 10
RECONNECT_BASE_SECONDS = 1
RECONNECT_MAX_SECONDS = 20
SCAN_INTERVAL_SECONDS = 0.05
MARKET_REFRESH_INTERVAL_SECONDS = 2.0
EXPIRY_INTERVAL_SECONDS = 15 * 60
EXPIRY_ALERT_THRESHOLD_SECONDS = 4 * 60
EXPIRY_TIMER_CHECK_INTERVAL_SECONDS = 1.0
SIGNAL_SUPPRESSION_SECONDS = int(os.getenv("SIGNAL_SUPPRESSION_SECONDS", "60"))

KALSHI_KEY_ID = os.getenv("KALSHI_ACCESS_KEY")
KALSHI_PRIVATE_KEY_PATH = os.getenv("KALSHI_PRIVATE_KEY_PATH")

SignalHandler = Callable[[dict[str, Any]], Optional[Awaitable[None]]]
SignalGateState = dict[str, Any]


def dispatch_telegram_alert(message: str) -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return

    task = loop.create_task(send_signal(message))

    def _log_send_error(done_task: asyncio.Task[None]) -> None:
        try:
            done_task.result()
        except Exception as exc:
            print(f"Failed to send Telegram alert: {exc}")

    task.add_done_callback(_log_send_error)


def next_expiry_epoch(now_epoch_seconds: float) -> int:
    return ((int(now_epoch_seconds) // EXPIRY_INTERVAL_SECONDS) + 1) * EXPIRY_INTERVAL_SECONDS


def format_duration_mm_ss(total_seconds: float) -> str:
    remaining = max(0, int(round(total_seconds)))
    minutes, seconds = divmod(remaining, 60)
    return f"{minutes:02d}:{seconds:02d}"


def seconds_to_next_expiry(now_epoch_seconds: Optional[float] = None) -> float:
    now_epoch = time.time() if now_epoch_seconds is None else now_epoch_seconds
    return max(0.0, next_expiry_epoch(now_epoch) - now_epoch)


def should_suppress_signals(seconds_until_expiry: float) -> bool:
    return SIGNAL_SUPPRESSION_SECONDS > 0 and seconds_until_expiry <= SIGNAL_SUPPRESSION_SECONDS


def is_in_expiry_alert_window(seconds_until_expiry: float) -> bool:
    return seconds_until_expiry <= EXPIRY_ALERT_THRESHOLD_SECONDS


def should_suppress_after_expiry(signal_gate_state: Optional[SignalGateState]) -> bool:
    return bool(signal_gate_state and signal_gate_state.get("suppress_until_new_market", False))


def release_post_expiry_suppression_if_needed(
    signal_gate_state: Optional[SignalGateState],
    ticker: str,
    source: str,
) -> None:
    if not should_suppress_after_expiry(signal_gate_state):
        return
    if signal_gate_state is None:
        return
    signal_gate_state["suppress_until_new_market"] = False
    timestamp = datetime.now(timezone.utc).isoformat()
    alert_message = (
        f"[{timestamp}] SIGNAL SUPPRESSION CLEARED {ticker}: "
        f"reason=new_market_detected, source={source}"
    )
    print(alert_message)
    dispatch_telegram_alert(alert_message)


def is_series_market_ticker(ticker: Any) -> bool:
    return isinstance(ticker, str) and ticker.startswith(SERIES_TICKER)


def extract_market_ticker(payload: dict[str, Any]) -> Optional[str]:
    ticker = payload.get("market_ticker") or payload.get("ticker")
    if isinstance(ticker, str):
        return ticker
    return None


def market_instance_key(payload: dict[str, Any]) -> str:
    ticker = extract_market_ticker(payload) or "unknown_ticker"
    market_id = payload.get("market_id")
    if market_id is not None:
        return f"{ticker}|market_id={market_id}"

    open_marker = first_present(payload, ["open_ts", "open_time", "open_datetime"])
    close_marker = first_present(payload, ["close_ts", "close_time", "expiration_time"])
    if open_marker is None and close_marker is None:
        return ticker
    return f"{ticker}|open={open_marker}|close={close_marker}"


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


def normalize_dollar_price(value: Any) -> Optional[float]:
    price = to_float(value)
    if price is None:
        return None
    # Some Kalshi websocket fields are cents (e.g., 53), others are dollars (0.53).
    if price > 1 and price <= 100:
        return round(price / 100.0, 4)
    return round(price, 4)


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


def load_private_key(path: str) -> Any:
    key_bytes = Path(path).read_bytes()
    return serialization.load_pem_private_key(key_bytes, password=None)


def create_ws_headers(private_key: Any) -> dict[str, str]:
    timestamp = str(int(time.time() * 1000))
    signature = sign_pss_text(private_key, f"{timestamp}GET{WS_PATH}")
    return {
        "KALSHI-ACCESS-KEY": KALSHI_KEY_ID or "",
        "KALSHI-ACCESS-SIGNATURE": signature,
        "KALSHI-ACCESS-TIMESTAMP": timestamp,
    }


def fetch_open_markets(session: requests.Session) -> list[dict[str, Any]]:
    params = {"series_ticker": SERIES_TICKER, "status": "open"}
    response = session.get(REST_API_URL, params=params, timeout=REQUEST_TIMEOUT_SECONDS)
    response.raise_for_status()
    payload = response.json()
    markets = payload.get("markets", [])
    if not isinstance(markets, list):
        return []
    return [market for market in markets if isinstance(market, dict)]


def market_prices_from_rest_market(market: dict[str, Any]) -> tuple[Optional[float], Optional[float]]:
    yes_price = normalize_dollar_price(
        first_present(market, ["yes_ask_dollars", "yes_ask", "yes_price"])
    )
    no_price = normalize_dollar_price(first_present(market, ["no_ask_dollars", "no_ask", "no_price"]))
    if no_price is None and yes_price is not None:
        no_price = round(max(0.0, min(1.0, 1.0 - yes_price)), 4)
    return yes_price, no_price


def resolve_prices_for_ticker(
    ticker: str,
    ws_prices: dict[str, tuple[Optional[float], Optional[float]]],
    rest_prices: dict[str, tuple[Optional[float], Optional[float]]],
) -> tuple[Optional[float], Optional[float], str]:
    ws_yes, ws_no = ws_prices.get(ticker, (None, None))
    rest_yes, rest_no = rest_prices.get(ticker, (None, None))
    yes_price = ws_yes if ws_yes is not None else rest_yes
    no_price = ws_no if ws_no is not None else rest_no
    source = "websocket" if ws_yes is not None or ws_no is not None else "rest_fallback"
    return yes_price, no_price, source


def get_prices_from_ticker_msg(msg: dict[str, Any]) -> tuple[Optional[float], Optional[float]]:
    yes_price = normalize_dollar_price(
        first_present(
            msg,
            [
                "yes_ask_dollars",
                "yes_bid_dollars",
                "yes_ask",
                "yes_bid",
                "yes_price",
                "price",
                "last_price",
            ],
        )
    )
    no_price = normalize_dollar_price(
        first_present(
            msg,
            [
                "no_ask_dollars",
                "no_bid_dollars",
                "no_ask",
                "no_bid",
                "no_price",
            ],
        )
    )
    # Kalshi ticker updates often include YES updates without NO ask fields.
    # Derive NO as (1 - YES) when direct NO quotes are absent.
    if no_price is None and yes_price is not None:
        no_price = round(max(0.0, min(1.0, 1.0 - yes_price)), 4)
    return yes_price, no_price


def classify_range(price: Optional[float]) -> Optional[str]:
    if price is None:
        return None
    if IN_RANGE_MIN <= price <= IN_RANGE_MAX:
        return "in_range"
    return "out_of_range"


def evaluate_ticker_state(
    ticker: str,
    yes_price: Optional[float],
    no_price: Optional[float],
    last_states: dict[str, dict[str, Optional[str]]],
    signal_gate_state: Optional[SignalGateState] = None,
    signal_handler: Optional[SignalHandler] = None,
) -> None:
    if not is_series_market_ticker(ticker):
        return

    current = {
        "yes": classify_range(yes_price),
        "no": classify_range(no_price),
    }
    previous = last_states.setdefault(ticker, {"yes": None, "no": None})
    now_epoch = time.time()
    expiry_epoch = next_expiry_epoch(now_epoch)
    seconds_until_expiry = expiry_epoch - now_epoch
    timestamp = datetime.now(timezone.utc).isoformat()
    emitted_in_range_keys: set[str] = set()
    if signal_gate_state is not None:
        tracked_epoch = signal_gate_state.get("in_range_window_epoch")
        if tracked_epoch != expiry_epoch:
            signal_gate_state["in_range_window_epoch"] = expiry_epoch
            signal_gate_state["in_range_window_emitted_keys"] = set()
        stored_keys = signal_gate_state.get("in_range_window_emitted_keys")
        if isinstance(stored_keys, set):
            emitted_in_range_keys = stored_keys

    changed_sides = [side for side in ("yes", "no") if current[side] != previous[side]]
    if changed_sides:
        for side in changed_sides:
            new_state = current[side]
            old_state = previous[side]
            if new_state is None:
                continue
            price = yes_price if side == "yes" else no_price
            if old_state is None:
                # Initialize state without firing a transition alert on first observation.
                continue
            if not is_in_expiry_alert_window(seconds_until_expiry):
                continue
            if should_suppress_signals(seconds_until_expiry):
                continue
            if should_suppress_after_expiry(signal_gate_state):
                continue
            signal_payload: dict[str, Any] = {
                "timestamp": timestamp,
                "ticker": ticker,
                "side": side,
                "state": new_state,
                "price": price,
                "range_min": IN_RANGE_MIN,
                "range_max": IN_RANGE_MAX,
                "seconds_until_expiry": seconds_until_expiry,
                "expiry_alert_threshold_seconds": EXPIRY_ALERT_THRESHOLD_SECONDS,
            }
            if new_state == "in_range":
                alert_message = (
                    f"[{timestamp}] IN_RANGE ALERT {ticker} {side}: "
                    f"price={price:.4f}, target_range=${IN_RANGE_MIN:.2f}-${IN_RANGE_MAX:.2f}"
                )
                target_hint_message = (
                    f"[{timestamp}] TARGET_MARKET_TICKER_HINT={ticker} "
                    f"(copy this into TARGET_MARKET_TICKER)"
                )
                print(alert_message)
                print(target_hint_message)
                dispatch_telegram_alert(alert_message)
                dispatch_telegram_alert(target_hint_message)
                if signal_handler is not None:
                    maybe_awaitable = signal_handler(signal_payload)
                    if maybe_awaitable is not None:
                        asyncio.create_task(maybe_awaitable)
                emitted_in_range_keys.add(f"{ticker}|{side}")
            else:
                alert_message = (
                    f"[{timestamp}] OUT_OF_RANGE ALERT {ticker} {side}: "
                    f"price={price:.4f}, target_range=${IN_RANGE_MIN:.2f}-${IN_RANGE_MAX:.2f}"
                )
                print(alert_message)
                dispatch_telegram_alert(alert_message)
                if signal_handler is not None:
                    maybe_awaitable = signal_handler(signal_payload)
                    if maybe_awaitable is not None:
                        asyncio.create_task(maybe_awaitable)

    # If a side is already in-range when the expiry window begins, emit one in-range signal
    # so trader logic can still enter a position for that expiry cycle.
    if (
        is_in_expiry_alert_window(seconds_until_expiry)
        and not should_suppress_signals(seconds_until_expiry)
        and not should_suppress_after_expiry(signal_gate_state)
    ):
        for side in ("yes", "no"):
            if current[side] != "in_range" or previous[side] not in {None, "in_range"}:
                continue
            emitted_key = f"{ticker}|{side}"
            if emitted_key in emitted_in_range_keys:
                continue
            price = yes_price if side == "yes" else no_price
            if price is None:
                continue
            signal_payload: dict[str, Any] = {
                "timestamp": timestamp,
                "ticker": ticker,
                "side": side,
                "state": "in_range",
                "price": price,
                "range_min": IN_RANGE_MIN,
                "range_max": IN_RANGE_MAX,
                "seconds_until_expiry": seconds_until_expiry,
                "expiry_alert_threshold_seconds": EXPIRY_ALERT_THRESHOLD_SECONDS,
                "trigger": "expiry_window_snapshot",
            }
            snapshot_message = (
                f"[{timestamp}] IN_RANGE WINDOW ENTRY {ticker} {side}: "
                f"price={price:.4f}, target_range=${IN_RANGE_MIN:.2f}-${IN_RANGE_MAX:.2f}"
            )
            print(snapshot_message)
            dispatch_telegram_alert(snapshot_message)
            if signal_handler is not None:
                maybe_awaitable = signal_handler(signal_payload)
                if maybe_awaitable is not None:
                    asyncio.create_task(maybe_awaitable)
            emitted_in_range_keys.add(emitted_key)

    if signal_gate_state is not None:
        signal_gate_state["in_range_window_emitted_keys"] = emitted_in_range_keys

    previous["yes"] = current["yes"]
    previous["no"] = current["no"]


async def expiry_alert_loop(signal_gate_state: SignalGateState) -> None:
    alerted_expiry_epoch: Optional[int] = None
    last_next_expiry_epoch: Optional[int] = None
    while True:
        now_epoch = time.time()
        expiry_epoch = next_expiry_epoch(now_epoch)
        if last_next_expiry_epoch is None:
            last_next_expiry_epoch = expiry_epoch
        elif expiry_epoch != last_next_expiry_epoch:
            signal_gate_state["suppress_until_new_market"] = True
            timestamp = datetime.now(timezone.utc).isoformat()
            alert_message = (
                f"[{timestamp}] SIGNAL SUPPRESSION ACTIVE {SERIES_TICKER}: "
                "reason=post_expiry_waiting_for_new_market"
            )
            print(alert_message)
            dispatch_telegram_alert(alert_message)
            last_next_expiry_epoch = expiry_epoch
        seconds_to_expiry = expiry_epoch - now_epoch
        if (
            seconds_to_expiry <= EXPIRY_ALERT_THRESHOLD_SECONDS
            and alerted_expiry_epoch != expiry_epoch
        ):
            expiry_dt = datetime.fromtimestamp(expiry_epoch, tz=timezone.utc).isoformat()
            alert_message = (
                f"[{datetime.now(timezone.utc).isoformat()}] EXPIRY TIMER ALERT "
                f"{SERIES_TICKER}: time_to_expiry={format_duration_mm_ss(seconds_to_expiry)}, "
                f"expiry_at_utc={expiry_dt}"
            )
            print(alert_message)
            dispatch_telegram_alert(alert_message)
            alerted_expiry_epoch = expiry_epoch
        await asyncio.sleep(EXPIRY_TIMER_CHECK_INTERVAL_SECONDS)


def update_latest_prices_from_ticker_message(
    msg: dict[str, Any], ws_prices: dict[str, tuple[Optional[float], Optional[float]]]
) -> None:
    ticker = msg.get("market_ticker") or msg.get("ticker")
    if not is_series_market_ticker(ticker):
        return
    ws_prices[ticker] = get_prices_from_ticker_msg(msg)


async def handle_market_lifecycle_message(
    msg: dict[str, Any],
    websocket: websockets.ClientConnection,
    known_market_instances: set[str],
    subscribed_tickers: set[str],
    command_state: dict[str, int],
    send_lock: asyncio.Lock,
    signal_gate_state: Optional[SignalGateState] = None,
    signal_handler: Optional[SignalHandler] = None,
) -> int:
    ticker = extract_market_ticker(msg)
    if ticker is None:
        market_obj = msg.get("market")
        if isinstance(market_obj, dict):
            ticker = extract_market_ticker(market_obj)
            if not isinstance(msg.get("market_id"), (str, int)):
                msg["market_id"] = market_obj.get("market_id")
            if msg.get("open_ts") is None:
                msg["open_ts"] = first_present(market_obj, ["open_ts", "open_time", "open_datetime"])
            if msg.get("close_ts") is None:
                msg["close_ts"] = first_present(
                    market_obj, ["close_ts", "close_time", "expiration_time"]
                )
    event_type = msg.get("event_type")
    if not is_series_market_ticker(ticker):
        return command_state["next_command_id"]
    if not isinstance(event_type, str):
        return command_state["next_command_id"]

    instance_key = market_instance_key(msg)
    if event_type in {"created", "open", "opened", "activated"} and instance_key not in known_market_instances:
        known_market_instances.add(instance_key)
        release_post_expiry_suppression_if_needed(
            signal_gate_state=signal_gate_state,
            ticker=ticker,
            source="market_lifecycle_v2",
        )
        if ticker not in subscribed_tickers:
            async with send_lock:
                subscribe_new_market_payload = {
                    "id": command_state["next_command_id"],
                    "cmd": "subscribe",
                    "params": {
                        "channels": ["ticker"],
                        "market_tickers": [ticker],
                    },
                }
                command_state["next_command_id"] += 1
                await websocket.send(json.dumps(subscribe_new_market_payload))
            subscribed_tickers.add(ticker)
        timestamp = datetime.now(timezone.utc).isoformat()
        alert_message = (
            f"[{timestamp}] NEW_MARKET ALERT {ticker}: event={event_type}, "
            f"source=market_lifecycle_v2, market_instance={instance_key}"
        )
        print(alert_message)
        dispatch_telegram_alert(alert_message)
        if signal_handler is not None:
            market_open_signal = {
                "type": "market_open",
                "timestamp": timestamp,
                "ticker": ticker,
                "source": "market_lifecycle_v2",
            }
            maybe_awaitable = signal_handler(market_open_signal)
            if maybe_awaitable is not None:
                asyncio.create_task(maybe_awaitable)

    return command_state["next_command_id"]


async def market_refresh_loop(
    session: requests.Session,
    websocket: websockets.ClientConnection,
    rest_prices: dict[str, tuple[Optional[float], Optional[float]]],
    known_market_instances: set[str],
    subscribed_tickers: set[str],
    command_state: dict[str, int],
    send_lock: asyncio.Lock,
    signal_gate_state: Optional[SignalGateState] = None,
    signal_handler: Optional[SignalHandler] = None,
) -> None:
    while True:
        await asyncio.sleep(MARKET_REFRESH_INTERVAL_SECONDS)
        try:
            latest_open_markets = await asyncio.to_thread(fetch_open_markets, session)
        except requests.RequestException as exc:
            print(f"Market refresh failed: {exc}")
            continue

        for market in latest_open_markets:
            ticker = extract_market_ticker(market)
            if not is_series_market_ticker(ticker):
                continue
            rest_prices[ticker] = market_prices_from_rest_market(market)

            instance_key = market_instance_key(market)
            if instance_key in known_market_instances:
                continue
            known_market_instances.add(instance_key)
            release_post_expiry_suppression_if_needed(
                signal_gate_state=signal_gate_state,
                ticker=ticker,
                source="rest_refresh",
            )

            if ticker not in subscribed_tickers:
                async with send_lock:
                    subscribe_new_market_payload = {
                        "id": command_state["next_command_id"],
                        "cmd": "subscribe",
                        "params": {
                            "channels": ["ticker"],
                            "market_tickers": [ticker],
                        },
                    }
                    command_state["next_command_id"] += 1
                    await websocket.send(json.dumps(subscribe_new_market_payload))
                subscribed_tickers.add(ticker)

            timestamp = datetime.now(timezone.utc).isoformat()
            alert_message = (
                f"[{timestamp}] NEW_MARKET ALERT {ticker}: "
                f"source=rest_refresh, market_instance={instance_key}"
            )
            print(alert_message)
            dispatch_telegram_alert(alert_message)
            if signal_handler is not None:
                market_open_signal = {
                    "type": "market_open",
                    "timestamp": timestamp,
                    "ticker": ticker,
                    "source": "rest_refresh",
                }
                maybe_awaitable = signal_handler(market_open_signal)
                if maybe_awaitable is not None:
                    asyncio.create_task(maybe_awaitable)


async def opportunity_scan_loop(
    ws_prices: dict[str, tuple[Optional[float], Optional[float]]],
    rest_prices: dict[str, tuple[Optional[float], Optional[float]]],
    last_states: dict[str, dict[str, Optional[str]]],
    signal_gate_state: Optional[SignalGateState] = None,
    signal_handler: Optional[SignalHandler] = None,
) -> None:
    while True:
        all_tickers = set(rest_prices) | set(ws_prices)
        for ticker in all_tickers:
            yes_price, no_price, _ = resolve_prices_for_ticker(ticker, ws_prices, rest_prices)
            evaluate_ticker_state(
                ticker=ticker,
                yes_price=yes_price,
                no_price=no_price,
                last_states=last_states,
                signal_gate_state=signal_gate_state,
                signal_handler=signal_handler,
            )
        await asyncio.sleep(SCAN_INTERVAL_SECONDS)


def print_initial_market_statuses(
    market_tickers: list[str],
    ws_prices: dict[str, tuple[Optional[float], Optional[float]]],
    rest_prices: dict[str, tuple[Optional[float], Optional[float]]],
) -> None:
    timestamp = datetime.now(timezone.utc).isoformat()
    header = f"[{timestamp}] INITIAL RANGE STATUS ({len(market_tickers)} open markets)"
    print(header)
    dispatch_telegram_alert(header)
    for ticker in market_tickers:
        yes_price, no_price, source = resolve_prices_for_ticker(ticker, ws_prices, rest_prices)
        yes_state = classify_range(yes_price)
        no_state = classify_range(no_price)
        yes_text = "UNKNOWN" if yes_state is None else yes_state.upper()
        no_text = "UNKNOWN" if no_state is None else no_state.upper()
        yes_value = "N/A" if yes_price is None else f"{yes_price:.4f}"
        no_value = "N/A" if no_price is None else f"{no_price:.4f}"
        status_line = (
            f"{ticker}: YES={yes_text} (price={yes_value}) | "
            f"NO={no_text} (price={no_value}) | source={source}"
        )
        print(f"  {status_line}")
        dispatch_telegram_alert(status_line)


async def run_stream(signal_handler: Optional[SignalHandler] = None) -> None:
    if not KALSHI_KEY_ID or not KALSHI_PRIVATE_KEY_PATH:
        raise RuntimeError(
            "Set KALSHI_ACCESS_KEY and KALSHI_PRIVATE_KEY_PATH to use websocket streaming."
        )

    private_key = load_private_key(KALSHI_PRIVATE_KEY_PATH)
    last_states: dict[str, dict[str, Optional[str]]] = {}

    with requests.Session() as session:
        session.trust_env = False
        try:
            open_markets = fetch_open_markets(session)
        except requests.RequestException as exc:
            raise RuntimeError(f"Failed to fetch open markets for {SERIES_TICKER}: {exc}") from exc
    market_tickers = [
        ticker
        for ticker in (market.get("ticker") for market in open_markets)
        if is_series_market_ticker(ticker)
    ]

    print(
        f"Starting websocket scanner for series={SERIES_TICKER}, "
        f"target_range=${IN_RANGE_MIN:.2f}-${IN_RANGE_MAX:.2f}, "
        f"open_markets={len(market_tickers)}"
    )

    backoff = RECONNECT_BASE_SECONDS
    known_market_instances = {
        market_instance_key(market)
        for market in open_markets
        if is_series_market_ticker(extract_market_ticker(market))
    }
    subscribed_tickers = set(market_tickers)
    rest_prices: dict[str, tuple[Optional[float], Optional[float]]] = {}
    ws_prices: dict[str, tuple[Optional[float], Optional[float]]] = {}
    signal_gate_state: SignalGateState = {"suppress_until_new_market": False}
    for market in open_markets:
        ticker = market.get("ticker")
        if is_series_market_ticker(ticker):
            rest_prices[ticker] = market_prices_from_rest_market(market)
    timer_task = asyncio.create_task(expiry_alert_loop(signal_gate_state=signal_gate_state))
    while True:
        try:
            headers = create_ws_headers(private_key)
            async with websockets.connect(WS_URL, additional_headers=headers) as websocket:
                command_state = {"next_command_id": 1}
                send_lock = asyncio.Lock()
                subscribe_ticker_payload: dict[str, Any] = {
                    "id": command_state["next_command_id"],
                    "cmd": "subscribe",
                    "params": {"channels": ["ticker"]},
                }
                if market_tickers:
                    subscribe_ticker_payload["params"]["market_tickers"] = market_tickers

                command_state["next_command_id"] += 1
                subscribe_lifecycle_payload: dict[str, Any] = {
                    "id": command_state["next_command_id"],
                    "cmd": "subscribe",
                    "params": {"channels": ["market_lifecycle_v2"]},
                }
                command_state["next_command_id"] += 1

                async with send_lock:
                    await websocket.send(json.dumps(subscribe_ticker_payload))
                    await websocket.send(json.dumps(subscribe_lifecycle_payload))
                print(
                    "Connected to Kalshi websocket and subscribed to ticker + "
                    "market_lifecycle_v2 channels."
                )
                print_initial_market_statuses(market_tickers, ws_prices, rest_prices)
                backoff = RECONNECT_BASE_SECONDS
                scan_task = asyncio.create_task(
                    opportunity_scan_loop(
                        ws_prices=ws_prices,
                        rest_prices=rest_prices,
                        last_states=last_states,
                        signal_gate_state=signal_gate_state,
                        signal_handler=signal_handler,
                    )
                )
                refresh_task = asyncio.create_task(
                    market_refresh_loop(
                        session=session,
                        websocket=websocket,
                        rest_prices=rest_prices,
                        known_market_instances=known_market_instances,
                        subscribed_tickers=subscribed_tickers,
                        command_state=command_state,
                        send_lock=send_lock,
                        signal_gate_state=signal_gate_state,
                        signal_handler=signal_handler,
                    )
                )

                try:
                    async for raw_message in websocket:
                        try:
                            data = json.loads(raw_message)
                        except json.JSONDecodeError:
                            continue

                        msg_type = data.get("type")
                        if msg_type == "error":
                            print(f"Websocket error payload: {data}")
                            continue

                        msg = data.get("msg", {})
                        if not isinstance(msg, dict):
                            continue

                        if msg_type == "ticker":
                            update_latest_prices_from_ticker_message(msg, ws_prices)
                            continue

                        if msg_type == "market_lifecycle_v2":
                            await handle_market_lifecycle_message(
                                msg=msg,
                                websocket=websocket,
                                known_market_instances=known_market_instances,
                                subscribed_tickers=subscribed_tickers,
                                command_state=command_state,
                                send_lock=send_lock,
                                signal_gate_state=signal_gate_state,
                                signal_handler=signal_handler,
                            )
                finally:
                    scan_task.cancel()
                    refresh_task.cancel()
                    await asyncio.gather(scan_task, refresh_task, return_exceptions=True)
        except Exception as exc:
            print(f"Websocket disconnected: {exc}. Reconnecting in {backoff}s...")
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, RECONNECT_MAX_SECONDS)


def main() -> None:
    asyncio.run(run_stream())


if __name__ == "__main__":
    main()

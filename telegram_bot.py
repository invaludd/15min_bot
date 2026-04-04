import asyncio
import os

from telegram import Bot

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "6367536948")

async def send_signal(message: str) -> None:
    if not BOT_TOKEN:
        raise RuntimeError("Set TELEGRAM_BOT_TOKEN before running this script.")

    bot = Bot(token=BOT_TOKEN)
    await bot.send_message(chat_id=CHAT_ID, text=message)


if __name__ == "__main__":
    try:
        asyncio.run(send_signal("Hello, world!"))
        print("Signal sent successfully")
    except Exception as e:
        print(f"Error sending signal: {e}")
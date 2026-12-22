import os
from telegram import Update, WebAppInfo, InlineKeyboardMarkup, InlineKeyboardButton
from telegram.ext import Application, CommandHandler, ContextTypes

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
WEBAPP_URL = os.getenv("WEBAPP_URL", "").strip()

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not WEBAPP_URL:
        await update.message.reply_text("Сначала укажи WEBAPP_URL в переменных окружения.")
        return
    keyboard = InlineKeyboardMarkup([[
        InlineKeyboardButton("🚀 Открыть TRADE PLAZA", web_app=WebAppInfo(url=WEBAPP_URL))
    ]])
    await update.message.reply_text(
        "🛡 TRADE PLAZA\n\nТестовая площадка для знакомства с интерфейсом безопасных сделок.\n"
        "Все сделки и суммы в этой версии демонстрационные.",
        reply_markup=keyboard
    )

def main():
    if not BOT_TOKEN:
        raise RuntimeError("Не задан BOT_TOKEN")
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    print("TRADE PLAZA bot is running...")
    app.run_polling()

if __name__ == "__main__":
    main()

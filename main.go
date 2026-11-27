package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Lifailon/ssh-bot/pkg/app"
	api "github.com/go-telegram-bot-api/telegram-bot-api/v5"
)

func main() {
	if err := run(); err != nil {
		log.Printf("[ERROR] Application stopped: %v", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	runtime, err := app.Bootstrap(".")
	if err != nil {
		return err
	}

	defer func() {
		if closeErr := runtime.Close(); closeErr != nil {
			log.Printf("[WARN] Session Manager shutdown failed")
		}
	}()

	bot, err := api.NewBotAPI(runtime.Config.TELEGRAM_BOT_TOKEN)
	if err != nil {
		var apiErr *api.Error

		if errors.As(err, &apiErr) {
			log.Printf(
				"[ERROR] Telegram API initialization failed: code=%d retry_after=%ds",
				apiErr.Code,
				apiErr.ResponseParameters.RetryAfter,
			)
		} else {
			log.Printf("[ERROR] Telegram API initialization failed: non-API error")
		}

		return errors.New("Telegram API initialization failed; see sanitized log")
	}

	log.Println("[INFO] NOC-SSH-Bot initialized")

	updatesConfig := api.NewUpdate(0)
	updatesConfig.Timeout = 30
	updates := bot.GetUpdatesChan(updatesConfig)

	// StopReceivingUpdates closes the receiver shutdown channel.
	// This goroutine is the only caller, so it is invoked exactly once.
	go func() {
		<-ctx.Done()
		bot.StopReceivingUpdates()
	}()

	commands := []api.BotCommand{
		{Command: "start", Description: "Start NOC bot"},
		{Command: "help", Description: "Show bot help"},
		{Command: "connect", Description: "Open gateway SSH session for a SITE_ID"},
		{Command: "sessions", Description: "List your active SSH sessions"},
		{Command: "disconnect", Description: "Close your SSH session by SITE_ID"},
	}

	_, err = bot.Request(api.NewSetMyCommands(commands...))
	if err != nil {
		log.Printf("[WARN] Telegram command registration failed")
	}

	for update := range updates {
		authorized, ok := authorizeUpdate(
			update,
			runtime.Config.TELEGRAM_ADMIN_IDS,
		)

		// Always acknowledge callback queries, including rejected ones.
		if update.CallbackQuery != nil {
			callbackText := ""
			if !ok {
				callbackText = "Access denied"
			}

			_, callbackErr := bot.Request(
				api.NewCallback(update.CallbackQuery.ID, callbackText),
			)
			if callbackErr != nil {
				log.Printf("[WARN] Callback acknowledgement failed")
			}

			if !ok {
				if update.CallbackQuery.From != nil {
					log.Printf(
						"[WARN] Unauthorized callback user_id=%d",
						update.CallbackQuery.From.ID,
					)
				} else {
					log.Printf("[WARN] Callback rejected: missing sender")
				}
				continue
			}

			log.Printf(
				"[INFO] Authorized callback user_id=%d",
				authorized.UserID,
			)

			_, sendErr := bot.Send(api.NewMessage(
				authorized.ChatID,
				"Menu SSH lama dinonaktifkan. Integrasi terminal perangkat belum aktif.",
			))
			if sendErr != nil {
				log.Printf("[WARN] Callback response delivery failed")
			}
			continue
		}

		if update.Message == nil {
			continue
		}

		if !ok {
			message := update.Message

			// Never reply to unauthorized group or non-private messages.
			if message.From != nil &&
				message.Chat != nil &&
				message.Chat.IsPrivate() &&
				message.Chat.ID == int64(message.From.ID) {

				_, sendErr := bot.Send(api.NewMessage(
					message.Chat.ID,
					"Access denied",
				))
				if sendErr != nil {
					log.Printf("[WARN] Access-denied response delivery failed")
				}

				log.Printf(
					"[WARN] Unauthorized message user_id=%d",
					message.From.ID,
				)
			}
			continue
		}

		log.Printf(
			"[INFO] Authorized message user_id=%d",
			authorized.UserID,
		)

		messageText := strings.TrimSpace(authorized.MessageText)

		// Session commands are processed only after authorizeUpdate succeeds.
		response, handled := app.HandleSessions(
			authorized.UserID,
			messageText,
			runtime.Sessions,
		)
		if !handled {
			response, handled = app.HandleDisconnect(
				authorized.UserID,
				messageText,
				runtime.Sessions,
			)
		}
		if handled {
			_, sendErr := bot.Send(api.NewMessage(
				authorized.ChatID,
				response,
			))
			if sendErr != nil {
				log.Printf("[WARN] Session command response delivery failed")
			}
			continue
		}

		// /connect is processed only after authorizeUpdate succeeds.
		response, handled = app.HandleConnect(
			ctx,
			authorized.UserID,
			messageText,
			runtime.Sessions,
		)
		if handled {
			_, sendErr := bot.Send(api.NewMessage(
				authorized.ChatID,
				response,
			))
			if sendErr != nil {
				log.Printf("[WARN] Connect response delivery failed")
			}
			continue
		}

		switch {
		case messageText == "/start" || messageText == "/help":
			response := "NOC-SSH-Bot\n\n" +
				"Akses administrator berhasil diverifikasi.\n\n" +
				"Perintah:\n" +
				"/connect SITE_ID - buka koneksi SSH gateway\n" +
				"/sessions - daftar sesi SSH Anda\n" +
				"/disconnect SITE_ID - tutup sesi SSH Anda\n\n" +
				"Terminal perangkat (PTY/Telnet) belum tersedia."

			_, sendErr := bot.Send(api.NewMessage(
				authorized.ChatID,
				response,
			))
			if sendErr != nil {
				log.Printf("[WARN] Help response delivery failed")
			}

		case messageText == "/host_list" ||
			messageText == "/exit" ||
			messageText == "exit" ||
			strings.HasPrefix(messageText, "/ssh") ||
			strings.HasPrefix(messageText, "cd "):

			_, sendErr := bot.Send(api.NewMessage(
				authorized.ChatID,
				"Fungsi SSH upstream dinonaktifkan sementara demi keamanan.",
			))
			if sendErr != nil {
				log.Printf("[WARN] Legacy-command response delivery failed")
			}

		default:
			_, sendErr := bot.Send(api.NewMessage(
				authorized.ChatID,
				"Terminal perangkat belum tersedia. Pesan tidak dieksekusi.",
			))
			if sendErr != nil {
				log.Printf("[WARN] Inactive-terminal response delivery failed")
			}
		}
	}

	log.Println("[INFO] Telegram update receiver stopped")
	return nil
}

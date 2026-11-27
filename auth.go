package main

import api "github.com/go-telegram-bot-api/telegram-bot-api/v5"

type authorizedUpdate struct {
	UserID      int64
	ChatID      int64
	MessageID   int
	MessageText string
	IsCallback  bool
	FirstName   string
	LastName    string
	UserName    string
}

func isTelegramAdmin(userID int64, adminIDs []int64) bool {
	if userID <= 0 {
		return false
	}

	for _, adminID := range adminIDs {
		if adminID == userID {
			return true
		}
	}

	return false
}

// authorizeUpdate accepts only registered administrators in their own
// private chat. Callback queries must have a regular message context.
func authorizeUpdate(update api.Update, adminIDs []int64) (authorizedUpdate, bool) {
	var result authorizedUpdate

	if update.Message != nil {
		message := update.Message
		if message.From == nil || message.Chat == nil {
			return result, false
		}

		userID := int64(message.From.ID)
		if !message.Chat.IsPrivate() || message.Chat.ID != userID {
			return result, false
		}
		if !isTelegramAdmin(userID, adminIDs) {
			return result, false
		}

		result = authorizedUpdate{
			UserID:      userID,
			ChatID:      message.Chat.ID,
			MessageID:   message.MessageID,
			MessageText: message.Text,
			FirstName:   message.From.FirstName,
			LastName:    message.From.LastName,
			UserName:    message.From.UserName,
		}
		return result, true
	}

	if update.CallbackQuery != nil {
		callback := update.CallbackQuery
		if callback.From == nil || callback.Message == nil ||
			callback.Message.Chat == nil {
			return result, false
		}

		userID := int64(callback.From.ID)
		chat := callback.Message.Chat

		if !chat.IsPrivate() || chat.ID != userID {
			return result, false
		}
		if !isTelegramAdmin(userID, adminIDs) {
			return result, false
		}

		result = authorizedUpdate{
			UserID:      userID,
			ChatID:      chat.ID,
			MessageID:   callback.Message.MessageID,
			MessageText: callback.Data,
			FirstName:   callback.From.FirstName,
			LastName:    callback.From.LastName,
			UserName:    callback.From.UserName,
			IsCallback:  true,
		}
		return result, true
	}

	return result, false
}

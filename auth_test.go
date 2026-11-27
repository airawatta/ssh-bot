package main

import (
	"testing"

	api "github.com/go-telegram-bot-api/telegram-bot-api/v5"
)

var testAdminIDs = []int64{123456, 789012}

func privateMessage(userID int64, chatID int64) *api.Message {
	return &api.Message{
		MessageID: 10,
		From: &api.User{
			ID:        userID,
			FirstName: "Test",
			UserName:  "tester",
		},
		Chat: &api.Chat{
			ID:   chatID,
			Type: "private",
		},
		Text: "/host_list",
	}
}

func TestAuthorizePrivateAdminMessage(t *testing.T) {
	update := api.Update{Message: privateMessage(123456, 123456)}
	got, ok := authorizeUpdate(update, testAdminIDs)
	if !ok {
		t.Fatal("authorized private admin was rejected")
	}
	if got.UserID != 123456 || got.ChatID != 123456 {
		t.Fatalf("unexpected identity: %+v", got)
	}
	if got.MessageText != "/host_list" || got.MessageID != 10 {
		t.Fatalf("unexpected message data: %+v", got)
	}
}

func TestAuthorizeMultipleAdmins(t *testing.T) {
	for _, id := range []int64{123456, 789012} {
		update := api.Update{Message: privateMessage(id, id)}
		if _, ok := authorizeUpdate(update, testAdminIDs); !ok {
			t.Errorf("administrator %d was rejected", id)
		}
	}
}

func TestRejectUnauthorizedMessage(t *testing.T) {
	update := api.Update{Message: privateMessage(555555, 555555)}
	if _, ok := authorizeUpdate(update, testAdminIDs); ok {
		t.Fatal("non-admin message was accepted")
	}
}

func TestRejectGroupMessage(t *testing.T) {
	message := privateMessage(123456, -100123456)
	message.Chat.Type = "supergroup"
	if _, ok := authorizeUpdate(api.Update{Message: message}, testAdminIDs); ok {
		t.Fatal("group message was accepted")
	}
}

func TestRejectMessageWithoutSenderOrChat(t *testing.T) {
	tests := []struct {
		name    string
		message *api.Message
	}{
		{"nil sender", &api.Message{Chat: &api.Chat{ID: 123456, Type: "private"}}},
		{"nil chat", &api.Message{From: &api.User{ID: 123456}}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := authorizeUpdate(api.Update{Message: tc.message}, testAdminIDs); ok {
				t.Fatal("malformed message was accepted")
			}
		})
	}
}

func TestAuthorizePrivateAdminCallback(t *testing.T) {
	update := api.Update{
		CallbackQuery: &api.CallbackQuery{
			ID:   "callback-1",
			From: &api.User{ID: 789012, FirstName: "Admin"},
			Message: &api.Message{
				MessageID: 20,
				Chat:      &api.Chat{ID: 789012, Type: "private"},
			},
			Data: "/ssh gateway-1",
		},
	}

	got, ok := authorizeUpdate(update, testAdminIDs)
	if !ok {
		t.Fatal("authorized private callback was rejected")
	}
	if !got.IsCallback || got.UserID != 789012 ||
		got.ChatID != 789012 || got.MessageID != 20 {
		t.Fatalf("unexpected callback context: %+v", got)
	}
	if got.MessageText != "/ssh gateway-1" {
		t.Fatalf("unexpected callback data: %q", got.MessageText)
	}
}

func TestRejectInvalidCallbacks(t *testing.T) {
	tests := []struct {
		name     string
		callback *api.CallbackQuery
	}{
		{"nil sender", &api.CallbackQuery{Message: &api.Message{Chat: &api.Chat{ID: 123456, Type: "private"}}}},
		{"nil message", &api.CallbackQuery{From: &api.User{ID: 123456}}},
		{"nil chat", &api.CallbackQuery{From: &api.User{ID: 123456}, Message: &api.Message{}}},
		{
			"unauthorized sender",
			&api.CallbackQuery{
				From:    &api.User{ID: 555555},
				Message: &api.Message{Chat: &api.Chat{ID: 555555, Type: "private"}},
			},
		},
		{
			"group callback",
			&api.CallbackQuery{
				From:    &api.User{ID: 123456},
				Message: &api.Message{Chat: &api.Chat{ID: -100123456, Type: "supergroup"}},
			},
		},
		{
			"private chat identity mismatch",
			&api.CallbackQuery{
				From:    &api.User{ID: 123456},
				Message: &api.Message{Chat: &api.Chat{ID: 789012, Type: "private"}},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := authorizeUpdate(api.Update{CallbackQuery: tc.callback}, testAdminIDs); ok {
				t.Fatal("invalid callback was accepted")
			}
		})
	}
}

func TestRejectUnsupportedUpdate(t *testing.T) {
	if _, ok := authorizeUpdate(api.Update{}, testAdminIDs); ok {
		t.Fatal("empty update was accepted")
	}
}

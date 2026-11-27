package app

import (
	"errors"
	"strings"
	"testing"

	"github.com/Lifailon/ssh-bot/pkg/session"
)

type sessionCommandTestManager struct {
	sessionsByAdmin map[int64][]session.SessionInfo
	listErr         error
	closeErr        error
	listedAdminID   int64
	closedSessionID string
	closedAdminID   int64
}

func (m *sessionCommandTestManager) List(adminID int64) ([]session.SessionInfo, error) {
	m.listedAdminID = adminID
	if m.listErr != nil {
		return nil, m.listErr
	}
	return m.sessionsByAdmin[adminID], nil
}

func (m *sessionCommandTestManager) CloseSession(sessionID string, adminID int64) error {
	m.closedSessionID = sessionID
	m.closedAdminID = adminID
	return m.closeErr
}

func TestHandleSessionsListsOnlyRequestingAdmin(t *testing.T) {
	manager := &sessionCommandTestManager{
		sessionsByAdmin: map[int64][]session.SessionInfo{
			123: {
				{
					ID:         "session-admin-123",
					AdminID:    123,
					SiteID:     "KSN710",
					DeviceName: "KSN710_TBG_SAMBA",
					GatewayID:  "GW01",
					State:      session.StateActive,
				},
			},
			456: {
				{
					ID:      "session-admin-456",
					AdminID: 456,
					SiteID:  "OTHER001",
				},
			},
		},
	}

	response, handled := HandleSessions(123, "/sessions", manager)

	if !handled {
		t.Fatal("expected command to be handled")
	}
	if manager.listedAdminID != 123 {
		t.Fatalf("List called with admin %d, want 123", manager.listedAdminID)
	}
	if !strings.Contains(response, "KSN710") {
		t.Fatalf("response does not contain owned session: %q", response)
	}
	if strings.Contains(response, "OTHER001") ||
		strings.Contains(response, "session-admin-456") {
		t.Fatalf("response exposed another admin's session: %q", response)
	}
}

func TestHandleSessionsEmptyAndInvalidInput(t *testing.T) {
	manager := &sessionCommandTestManager{
		sessionsByAdmin: map[int64][]session.SessionInfo{},
	}

	response, handled := HandleSessions(123, "/sessions", manager)
	if !handled || !strings.Contains(response, "Tidak ada sesi") {
		t.Fatalf("unexpected empty response: handled=%v response=%q", handled, response)
	}

	response, handled = HandleSessions(123, "/sessions extra", manager)
	if !handled || !strings.Contains(response, "/sessions") {
		t.Fatalf("unexpected usage response: handled=%v response=%q", handled, response)
	}

	_, handled = HandleSessions(0, "/sessions", manager)
	if !handled {
		t.Fatal("invalid admin command should still be handled")
	}
}

func TestHandleSessionsManagerError(t *testing.T) {
	manager := &sessionCommandTestManager{
		listErr: errors.New("internal manager error"),
	}

	response, handled := HandleSessions(123, "/sessions", manager)
	if !handled {
		t.Fatal("expected command to be handled")
	}
	if response != "Gagal mengambil daftar sesi." {
		t.Fatalf("unexpected response: %q", response)
	}
	if strings.Contains(response, "internal manager error") {
		t.Fatal("internal error leaked to user")
	}
}

func TestHandleDisconnectClosesOwnedSessionBySiteID(t *testing.T) {
	manager := &sessionCommandTestManager{
		sessionsByAdmin: map[int64][]session.SessionInfo{
			123: {
				{
					ID:      "session-ksn710",
					AdminID: 123,
					SiteID:  "KSN710",
					State:   session.StateActive,
				},
			},
		},
	}

	response, handled := HandleDisconnect(123, "/disconnect KSN710", manager)

	if !handled {
		t.Fatal("expected command to be handled")
	}
	if manager.closedSessionID != "session-ksn710" {
		t.Fatalf("closed session %q, want session-ksn710", manager.closedSessionID)
	}
	if manager.closedAdminID != 123 {
		t.Fatalf("CloseSession admin ID %d, want 123", manager.closedAdminID)
	}
	if !strings.Contains(response, "berhasil ditutup") {
		t.Fatalf("unexpected response: %q", response)
	}
}

func TestHandleDisconnectCannotCloseOtherAdminSession(t *testing.T) {
	manager := &sessionCommandTestManager{
		sessionsByAdmin: map[int64][]session.SessionInfo{
			456: {
				{
					ID:     "private-session",
					SiteID: "KSN710",
				},
			},
		},
	}

	response, handled := HandleDisconnect(123, "/disconnect KSN710", manager)

	if !handled {
		t.Fatal("expected command to be handled")
	}
	if manager.closedSessionID != "" {
		t.Fatalf("unexpected session closure: %q", manager.closedSessionID)
	}
	if !strings.Contains(response, "Tidak ditemukan sesi") {
		t.Fatalf("unexpected response: %q", response)
	}
}

func TestHandleDisconnectValidationAndErrors(t *testing.T) {
	manager := &sessionCommandTestManager{}

	tests := []struct {
		name string
		text string
		want string
	}{
		{"missing site", "/disconnect", "Format perintah"},
		{"extra argument", "/disconnect KSN710 extra", "Format perintah"},
		{"slash in site", "/disconnect KSN/710", "tidak valid"},
		{"pipe in site", "/disconnect KSN|710", "tidak valid"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response, handled := HandleDisconnect(123, tt.text, manager)
			if !handled || !strings.Contains(response, tt.want) {
				t.Fatalf("unexpected result: handled=%v response=%q", handled, response)
			}
		})
	}

	manager.sessionsByAdmin = map[int64][]session.SessionInfo{
		123: {
			{
				ID:     "session-ksn710",
				SiteID: "KSN710",
			},
		},
	}
	manager.closeErr = errors.New("internal close error")

	response, handled := HandleDisconnect(123, "/disconnect KSN710", manager)
	if !handled {
		t.Fatal("expected command to be handled")
	}
	if !strings.Contains(response, "tidak dapat ditutup") {
		t.Fatalf("unexpected close error response: %q", response)
	}
	if strings.Contains(response, "internal close error") {
		t.Fatal("internal close error leaked to user")
	}
}

func TestSessionCommandHandlersIgnoreOtherCommands(t *testing.T) {
	manager := &sessionCommandTestManager{}

	_, handled := HandleSessions(123, "/connect KSN710", manager)
	if handled {
		t.Fatal("HandleSessions handled an unrelated command")
	}

	_, handled = HandleDisconnect(123, "/sessions", manager)
	if handled {
		t.Fatal("HandleDisconnect handled an unrelated command")
	}
}

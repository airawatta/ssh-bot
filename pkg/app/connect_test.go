package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Lifailon/ssh-bot/pkg/session"
)

type fakeSessionOpener struct {
	info    session.SessionInfo
	err     error
	calls   int
	adminID int64
	siteID  string
}

func (f *fakeSessionOpener) Open(
	ctx context.Context,
	adminID int64,
	siteID string,
) (session.SessionInfo, error) {
	f.calls++
	f.adminID = adminID
	f.siteID = siteID
	return f.info, f.err
}

func TestHandleConnectSuccess(t *testing.T) {
	opener := &fakeSessionOpener{
		info: session.SessionInfo{
			ID:           "test-session-id",
			SiteID:       "KSN710",
			DeviceName:   "KSN710_TBG_SAMBA",
			ManagementIP: "172.25.144.104",
			GatewayID:    "GW01",
			State:        session.StateActive,
		},
	}

	response, handled := HandleConnect(
		context.Background(),
		12345,
		"/connect KSN710",
		opener,
	)

	if !handled {
		t.Fatal("expected command to be handled")
	}
	if opener.calls != 1 {
		t.Fatalf("expected one Open call, got %d", opener.calls)
	}
	if opener.adminID != 12345 || opener.siteID != "KSN710" {
		t.Fatalf("unexpected Open arguments: admin=%d site=%q", opener.adminID, opener.siteID)
	}

	for _, expected := range []string{
		"KSN710",
		"KSN710_TBG_SAMBA",
		"172.25.144.104",
		"GW01",
		"ACTIVE",
		"test-session-id",
		"Terminal perangkat: BELUM TERSEDIA",
	} {
		if !strings.Contains(response, expected) {
			t.Errorf("response does not contain %q", expected)
		}
	}
}

func TestHandleConnectCommandMention(t *testing.T) {
	opener := &fakeSessionOpener{}
	_, handled := HandleConnect(
		context.Background(),
		12345,
		"/connect@noc_bot KSN710",
		opener,
	)

	if !handled {
		t.Fatal("expected mentioned command to be handled")
	}
	if opener.calls != 1 || opener.siteID != "KSN710" {
		t.Fatalf("unexpected opener call: calls=%d site=%q", opener.calls, opener.siteID)
	}
}

func TestHandleConnectIgnoresOtherCommands(t *testing.T) {
	opener := &fakeSessionOpener{}
	_, handled := HandleConnect(
		context.Background(),
		12345,
		"/help",
		opener,
	)

	if handled {
		t.Fatal("expected unrelated command not to be handled")
	}
	if opener.calls != 0 {
		t.Fatalf("Open must not be called, got %d calls", opener.calls)
	}
}

func TestHandleConnectUsageAndInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		text string
	}{
		{"missing site", "/connect"},
		{"extra argument", "/connect KSN710 extra"},
		{"slash in site", "/connect ../KSN710"},
		{"pipe in site", "/connect KSN710|GW02"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opener := &fakeSessionOpener{}
			response, handled := HandleConnect(
				context.Background(),
				12345,
				tt.text,
				opener,
			)

			if !handled {
				t.Fatal("expected command to be handled")
			}
			if response == "" {
				t.Fatal("expected a user response")
			}
			if opener.calls != 0 {
				t.Fatalf("Open must not be called, got %d calls", opener.calls)
			}
		})
	}
}

func TestHandleConnectMapsSessionErrors(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"global limit", session.ErrSessionLimitGlobal, "Batas maksimum sesi aktif bot"},
		{"admin limit", session.ErrSessionLimitAdmin, "Batas maksimum sesi administrator"},
		{"duplicate", session.ErrDeviceSessionExists, "sesi aktif atau sedang dibuka"},
		{"manager closed", session.ErrManagerClosed, "Session Manager sedang tidak tersedia"},
		{"invalid site", session.ErrInvalidSiteID, "tidak valid"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opener := &fakeSessionOpener{err: tt.err}
			response, handled := HandleConnect(
				context.Background(),
				12345,
				"/connect KSN710",
				opener,
			)

			if !handled {
				t.Fatal("expected command to be handled")
			}
			if !strings.Contains(response, tt.want) {
				t.Fatalf("response %q does not contain %q", response, tt.want)
			}
		})
	}
}

func TestHandleConnectDoesNotExposeInternalError(t *testing.T) {
	opener := &fakeSessionOpener{
		err: errors.New("SSH password=secret-value handshake failed"),
	}

	response, handled := HandleConnect(
		context.Background(),
		12345,
		"/connect KSN710",
		opener,
	)

	if !handled {
		t.Fatal("expected command to be handled")
	}
	if strings.Contains(response, "secret-value") ||
		strings.Contains(response, "password") ||
		strings.Contains(response, "handshake") {
		t.Fatalf("internal error leaked in response: %q", response)
	}
}

func TestHandleConnectRejectsInvalidAdminAndNilOpener(t *testing.T) {
	opener := &fakeSessionOpener{}

	_, handled := HandleConnect(
		context.Background(),
		0,
		"/connect KSN710",
		opener,
	)
	if !handled {
		t.Fatal("expected command to be handled")
	}
	if opener.calls != 0 {
		t.Fatal("Open must not be called for invalid admin")
	}

	response, handled := HandleConnect(
		context.Background(),
		12345,
		"/connect KSN710",
		nil,
	)
	if !handled || !strings.Contains(response, "belum tersedia") {
		t.Fatal("expected safe unavailable response")
	}
}

func TestHandleConnectNilContext(t *testing.T) {
	opener := &fakeSessionOpener{}
	response, handled := HandleConnect(
		nil,
		12345,
		"/connect KSN710",
		opener,
	)

	if !handled || !strings.Contains(response, "tidak valid") {
		t.Fatal("expected invalid request response")
	}
	if opener.calls != 0 {
		t.Fatal("Open must not be called with nil context")
	}
}

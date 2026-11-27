package app

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"
)

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()

	var buffer bytes.Buffer
	previousWriter := log.Writer()
	previousFlags := log.Flags()

	log.SetOutput(&buffer)
	log.SetFlags(0)

	t.Cleanup(func() {
		log.SetOutput(previousWriter)
		log.SetFlags(previousFlags)
	})

	return &buffer
}

func TestHandleConnectLogsFailureLocallyWithoutExposingIt(t *testing.T) {
	buffer := captureLog(t)

	opener := &fakeSessionOpener{
		err: errors.New("gateway credential GW01_AUTH_PASSWORD is missing or empty"),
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

	logged := buffer.String()
	for _, want := range []string{
		"[CONNECT_FAILED]",
		"admin_id=12345",
		`site_id="KSN710"`,
		"GW01_AUTH_PASSWORD is missing or empty",
	} {
		if !strings.Contains(logged, want) {
			t.Fatalf("log is missing %q: %q", want, logged)
		}
	}

	if strings.Contains(response, "GW01_AUTH_PASSWORD") ||
		strings.Contains(response, "missing") {
		t.Fatalf("internal detail leaked to Telegram response: %q", response)
	}
}

func TestHandleConnectLogEscapesControlCharacters(t *testing.T) {
	buffer := captureLog(t)

	opener := &fakeSessionOpener{
		err: errors.New("failure\n[INFO] forged log line"),
	}

	_, _ = HandleConnect(
		context.Background(),
		12345,
		"/connect KSN710",
		opener,
	)

	logged := strings.TrimSuffix(buffer.String(), "\n")
	if strings.Contains(logged, "\n") {
		t.Fatalf("log entry must stay on one line: %q", logged)
	}
}

func TestHandleConnectDoesNotLogOnSuccess(t *testing.T) {
	buffer := captureLog(t)

	opener := &fakeSessionOpener{}

	_, _ = HandleConnect(
		context.Background(),
		12345,
		"/connect KSN710",
		opener,
	)

	if strings.Contains(buffer.String(), "[CONNECT_FAILED]") {
		t.Fatalf("unexpected failure log on success: %q", buffer.String())
	}
}

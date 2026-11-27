package env

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func validConfig(extra string) string {
	return "TELEGRAM_BOT_TOKEN=test-token\n" +
		"TELEGRAM_USER_ID=123456\n" + extra
}

func TestLoadDefaultsAndSessionLimits(t *testing.T) {
	path := writeConfig(t, validConfig(""))

	var cfg Env
	if err := cfg.Load(path); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.SSH_PORT != "22" {
		t.Errorf("SSH_PORT = %q, want 22", cfg.SSH_PORT)
	}
	if cfg.SSH_CONNECT_TIMEOUT != "15" {
		t.Errorf("SSH_CONNECT_TIMEOUT = %q, want 15", cfg.SSH_CONNECT_TIMEOUT)
	}
	if cfg.MAX_ACTIVE_SESSIONS != 5 {
		t.Errorf("MAX_ACTIVE_SESSIONS = %d, want 5", cfg.MAX_ACTIVE_SESSIONS)
	}
	if cfg.MAX_SESSIONS_PER_ADMIN != 3 {
		t.Errorf("MAX_SESSIONS_PER_ADMIN = %d, want 3", cfg.MAX_SESSIONS_PER_ADMIN)
	}
	if cfg.SESSION_IDLE_TIMEOUT != 30*time.Minute {
		t.Errorf("SESSION_IDLE_TIMEOUT = %s, want 30m", cfg.SESSION_IDLE_TIMEOUT)
	}
	if len(cfg.SSH_HOST_LIST) != 0 {
		t.Errorf("expected empty host list, got %#v", cfg.SSH_HOST_LIST)
	}
}

func TestLoadPreservesSpecialCharacters(t *testing.T) {
	content := validConfig(
		"SSH_PASSWORD=\"p=a#s=s#word\"\n" +
			"SSH_HOST_LIST=host-a, host-b\n",
	)
	path := writeConfig(t, content)

	var cfg Env
	if err := cfg.Load(path); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.SSH_PASSWORD != "p=a#s=s#word" {
		t.Errorf("password was altered: %q", cfg.SSH_PASSWORD)
	}
	if len(cfg.SSH_HOST_LIST) != 2 {
		t.Fatalf("host list length = %d, want 2", len(cfg.SSH_HOST_LIST))
	}
}

func TestLoadSessionOverrides(t *testing.T) {
	content := validConfig(
		"MAX_ACTIVE_SESSIONS=10\n" +
			"MAX_SESSIONS_PER_ADMIN=4\n" +
			"SESSION_IDLE_TIMEOUT=45m\n",
	)
	path := writeConfig(t, content)

	var cfg Env
	if err := cfg.Load(path); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if cfg.MAX_ACTIVE_SESSIONS != 10 ||
		cfg.MAX_SESSIONS_PER_ADMIN != 4 ||
		cfg.SESSION_IDLE_TIMEOUT != 45*time.Minute {
		t.Fatalf("unexpected session configuration: %+v", cfg)
	}
}

func TestLoadRejectsInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name  string
		extra string
	}{
		{"invalid Telegram ID", "TELEGRAM_USER_ID=abc\n"},
		{"invalid SSH port", "SSH_PORT=70000\n"},
		{"invalid SSH timeout", "SSH_CONNECT_TIMEOUT=0\n"},
		{"invalid boolean", "PARALLEL_EXEC=maybe\n"},
		{"admin limit exceeds global", "MAX_ACTIVE_SESSIONS=2\nMAX_SESSIONS_PER_ADMIN=3\n"},
		{"invalid idle timeout", "SESSION_IDLE_TIMEOUT=10s\n"},
		{"invalid session count", "MAX_ACTIVE_SESSIONS=0\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			content := validConfig(tc.extra)
			path := writeConfig(t, content)

			var cfg Env
			if err := cfg.Load(path); err == nil {
				t.Fatal("expected configuration validation error")
			}
		})
	}
}

func TestLoadRejectsDuplicateKeys(t *testing.T) {
	path := writeConfig(t, validConfig("SSH_PORT=22\nSSH_PORT=2222\n"))

	var cfg Env
	if err := cfg.Load(path); err == nil {
		t.Fatal("expected duplicate-key error")
	}
}

func TestPrintEnvDoesNotExposeSecrets(t *testing.T) {
	cfg := Env{
		TELEGRAM_BOT_TOKEN:     "BOT_SECRET_TOKEN",
		TELEGRAM_USER_ID:       123456,
		SSH_PASSWORD:           "GATEWAY_SECRET_PASSWORD",
		SSH_PRIVATE_KEY_PATH:   "C:\\private\\secret_key",
		SSH_PORT:               "22",
		SSH_CONNECT_TIMEOUT:    "15",
		MAX_ACTIVE_SESSIONS:    5,
		MAX_SESSIONS_PER_ADMIN: 3,
		SESSION_IDLE_TIMEOUT:   30 * time.Minute,
	}

	var output bytes.Buffer
	oldOutput := log.Writer()
	oldFlags := log.Flags()
	log.SetOutput(&output)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldOutput)
		log.SetFlags(oldFlags)
	}()

	cfg.PrintEnv()
	got := output.String()

	for _, secret := range []string{
		cfg.TELEGRAM_BOT_TOKEN,
		cfg.SSH_PASSWORD,
		cfg.SSH_PRIVATE_KEY_PATH,
	} {
		if strings.Contains(got, secret) {
			t.Errorf("PrintEnv leaked sensitive value %q", secret)
		}
	}
}

// Multi-admin configuration tests.
func TestLoadMultipleAdmins(t *testing.T) {
	content := "TELEGRAM_BOT_TOKEN=test-token\n" +
		"TELEGRAM_ADMIN_IDS=123456,789012,345678\n"

	path := writeConfig(t, content)
	var cfg Env

	if err := cfg.Load(path); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	want := []int64{123456, 789012, 345678}
	if len(cfg.TELEGRAM_ADMIN_IDS) != len(want) {
		t.Fatalf("admin count = %d, want %d", len(cfg.TELEGRAM_ADMIN_IDS), len(want))
	}

	for i, id := range want {
		if cfg.TELEGRAM_ADMIN_IDS[i] != id {
			t.Errorf("admin ID at index %d = %d, want %d", i, cfg.TELEGRAM_ADMIN_IDS[i], id)
		}
	}

	if cfg.TELEGRAM_USER_ID != want[0] {
		t.Errorf("legacy ID = %d, want first admin ID %d", cfg.TELEGRAM_USER_ID, want[0])
	}
}

func TestLoadLegacyAdminFallback(t *testing.T) {
	path := writeConfig(t, validConfig(""))

	var cfg Env
	if err := cfg.Load(path); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if len(cfg.TELEGRAM_ADMIN_IDS) != 1 || cfg.TELEGRAM_ADMIN_IDS[0] != 123456 {
		t.Fatalf("unexpected legacy fallback: %#v", cfg.TELEGRAM_ADMIN_IDS)
	}
}

func TestLoadNewAdminListTakesPrecedence(t *testing.T) {
	content := "TELEGRAM_BOT_TOKEN=test-token\n" +
		"TELEGRAM_ADMIN_IDS=789012,345678\n" +
		"TELEGRAM_USER_ID=not-a-number\n"

	path := writeConfig(t, content)
	var cfg Env

	if err := cfg.Load(path); err != nil {
		t.Fatalf("new admin list should take precedence over legacy value: %v", err)
	}

	if len(cfg.TELEGRAM_ADMIN_IDS) != 2 ||
		cfg.TELEGRAM_ADMIN_IDS[0] != 789012 ||
		cfg.TELEGRAM_ADMIN_IDS[1] != 345678 {
		t.Fatalf("unexpected admin IDs: %#v", cfg.TELEGRAM_ADMIN_IDS)
	}
}

func TestLoadRejectsInvalidAdminLists(t *testing.T) {
	tests := []struct {
		name string
		list string
	}{
		{"empty list", ""},
		{"zero ID", "123,0"},
		{"negative ID", "123,-456"},
		{"non-numeric ID", "123,abc"},
		{"duplicate ID", "123,456,123"},
		{"empty middle entry", "123,,456"},
		{"empty final entry", "123,"},
		{"empty first entry", ",123"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			content := "TELEGRAM_BOT_TOKEN=test-token\n" +
				"TELEGRAM_ADMIN_IDS=" + tc.list + "\n"

			path := writeConfig(t, content)
			var cfg Env

			if err := cfg.Load(path); err == nil {
				t.Fatal("expected invalid administrator configuration error")
			}
		})
	}
}

func TestLoadRejectsInvalidLegacyAdminID(t *testing.T) {
	content := "TELEGRAM_BOT_TOKEN=test-token\n" +
		"TELEGRAM_USER_ID=invalid\n"

	path := writeConfig(t, content)
	var cfg Env

	if err := cfg.Load(path); err == nil {
		t.Fatal("expected invalid legacy administrator ID error")
	}
}

// Gateway credential resolver tests.
func TestResolveGatewayPasswordForTwoGateways(t *testing.T) {
	path := writeConfig(t, validConfig(
		"GW01_AUTH_PASSWORD=\"first=p#ssword\"\n"+
			"GW02_AUTH_PASSWORD=\"second=p#ssword\"\n",
	))

	var cfg Env
	if err := cfg.Load(path); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	tests := []struct {
		reference string
		want      string
	}{
		{"GW01_AUTH", "first=p#ssword"},
		{"GW02_AUTH", "second=p#ssword"},
	}

	for _, tc := range tests {
		got, err := cfg.ResolveGatewayPassword(tc.reference)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tc.reference, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: password mismatch", tc.reference)
		}
	}
}

func TestResolveGatewayPasswordRejectsMissingOrEmpty(t *testing.T) {
	tests := []struct {
		name  string
		extra string
	}{
		{"missing", ""},
		{"empty", "GW01_AUTH_PASSWORD=\"\"\n"},
		{"whitespace", "GW01_AUTH_PASSWORD=\"   \"\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, validConfig(tc.extra))
			var cfg Env

			if err := cfg.Load(path); err != nil {
				t.Fatalf("Load returned error: %v", err)
			}

			if _, err := cfg.ResolveGatewayPassword("GW01_AUTH"); err == nil {
				t.Fatal("expected missing/empty credential error")
			}
		})
	}
}

func TestResolveGatewayPasswordRejectsUnknownReference(t *testing.T) {
	cfg := Env{
		gatewayPasswords: map[string]string{
			"GW01_AUTH": "test-secret",
			"GW02_AUTH": "test-secret-2",
		},
	}

	if _, err := cfg.ResolveGatewayPassword("OTHER_AUTH"); err == nil {
		t.Fatal("expected unsupported reference error")
	}
}

func TestResolveGatewayPasswordDoesNotFallbackToLegacyPassword(t *testing.T) {
	cfg := Env{
		SSH_PASSWORD: "legacy-secret",
		gatewayPasswords: map[string]string{
			"GW01_AUTH": "",
			"GW02_AUTH": "",
		},
	}

	if _, err := cfg.ResolveGatewayPassword("GW01_AUTH"); err == nil {
		t.Fatal("resolver must not fall back to SSH_PASSWORD")
	}
}

func TestResolveGatewayPasswordErrorDoesNotExposeSecret(t *testing.T) {
	const secret = "DO_NOT_LEAK_THIS_SECRET"

	cfg := Env{
		gatewayPasswords: map[string]string{
			"GW01_AUTH": secret,
		},
	}

	_, err := cfg.ResolveGatewayPassword("INVALID_AUTH")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatal("error leaked credential")
	}
}

package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeBootstrapFixtures(t *testing.T) string {
	t.Helper()

	root := t.TempDir()

	if err := os.MkdirAll(
		filepath.Join(root, "data", "inventory"),
		0755,
	); err != nil {
		t.Fatal(err)
	}

	envContent := "" +
		"TELEGRAM_BOT_TOKEN=test-token\n" +
		"TELEGRAM_ADMIN_IDS=123456789\n"

	if err := os.WriteFile(
		filepath.Join(root, ".env"),
		[]byte(envContent),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	inventoryContent := `{
  "schema_version": "1.0.0",
  "gateways": [],
  "devices": []
}`

	if err := os.WriteFile(
		filepath.Join(root, InventoryPath),
		[]byte(inventoryContent),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	return root
}

func TestBootstrapCreatesRuntimeWithoutConnecting(t *testing.T) {
	root := writeBootstrapFixtures(t)

	runtime, err := Bootstrap(root)
	if err != nil {
		t.Fatalf("Bootstrap() error = %v", err)
	}

	if runtime == nil {
		t.Fatal("Bootstrap() returned nil runtime")
	}

	if runtime.Config == nil {
		t.Fatal("runtime config is nil")
	}

	if runtime.Resolver == nil {
		t.Fatal("runtime resolver is nil")
	}

	if runtime.Sessions == nil {
		t.Fatal("runtime session manager is nil")
	}

	if runtime.Config.MAX_ACTIVE_SESSIONS != 5 {
		t.Fatalf(
			"MAX_ACTIVE_SESSIONS = %d, want 5",
			runtime.Config.MAX_ACTIVE_SESSIONS,
		)
	}

	if runtime.Config.MAX_SESSIONS_PER_ADMIN != 3 {
		t.Fatalf(
			"MAX_SESSIONS_PER_ADMIN = %d, want 3",
			runtime.Config.MAX_SESSIONS_PER_ADMIN,
		)
	}

	if runtime.Config.SESSION_IDLE_TIMEOUT != 30*time.Minute {
		t.Fatalf(
			"SESSION_IDLE_TIMEOUT = %v, want 30m",
			runtime.Config.SESSION_IDLE_TIMEOUT,
		)
	}

	if err := runtime.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestBootstrapRejectsMissingConfiguration(t *testing.T) {
	root := t.TempDir()

	_, err := Bootstrap(root)
	if err == nil {
		t.Fatal("Bootstrap() expected configuration error")
	}
}

func TestBootstrapRejectsInvalidInventory(t *testing.T) {
	root := writeBootstrapFixtures(t)

	inventoryPath := filepath.Join(root, InventoryPath)
	if err := os.WriteFile(
		inventoryPath,
		[]byte(`{"schema_version":"1.0.0","gateways":[]}`),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	_, err := Bootstrap(root)
	if err == nil {
		t.Fatal("Bootstrap() expected inventory validation error")
	}
}

func TestRuntimeCloseIsNilSafe(t *testing.T) {
	var runtime *Runtime

	if err := runtime.Close(); err != nil {
		t.Fatalf("nil Runtime.Close() error = %v", err)
	}
}

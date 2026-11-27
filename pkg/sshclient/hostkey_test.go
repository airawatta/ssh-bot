package sshclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Lifailon/ssh-bot/pkg/inventory"
)

func testHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	key, err := ssh.NewPublicKey(privateKey.Public())
	if err != nil {
		t.Fatal(err)
	}

	return key
}

func testVerifier(t *testing.T, key ssh.PublicKey) (
	string,
	inventory.Gateway,
) {
	t.Helper()

	root := t.TempDir()
	configDir := filepath.Join(root, "config")

	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}

	knownHostsPath := filepath.Join(configDir, "known_hosts")
	line := knownhosts.Line(
		[]string{"[192.0.2.10]:2222"},
		key,
	)

	if err := os.WriteFile(
		knownHostsPath,
		[]byte(line+"\n"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	enabled := true
	gateway := inventory.Gateway{
		GatewayID:      "GW-TEST",
		Address:        "192.0.2.10",
		SSHPort:        2222,
		KnownHostsFile: "config/known_hosts",
		Enabled:        &enabled,
	}

	return root, gateway
}

func testRemoteAddr() net.Addr {
	return &net.TCPAddr{
		IP:   net.ParseIP("192.0.2.10"),
		Port: 2222,
	}
}

func TestHostKeyCallbackRejectsNilRemote(t *testing.T) {
	key := testHostKey(t)
	root, gateway := testVerifier(t, key)

	callback, err := NewHostKeyCallback(root, gateway)
	if err != nil {
		t.Fatal(err)
	}

	err = callback(
		net.JoinHostPort("192.0.2.10", "2222"),
		nil,
		key,
	)
	if err == nil {
		t.Fatal("expected nil remote rejection")
	}
}
func TestHostKeyCallbackAcceptsMatchingKey(t *testing.T) {
	key := testHostKey(t)
	root, gateway := testVerifier(t, key)

	callback, err := NewHostKeyCallback(root, gateway)
	if err != nil {
		t.Fatal(err)
	}

	err = callback(
		net.JoinHostPort("192.0.2.10", "2222"),
		testRemoteAddr(),
		key,
	)
	if err != nil {
		t.Fatalf("matching host key rejected: %v", err)
	}
}

func TestHostKeyCallbackRejectsUnknownKey(t *testing.T) {
	trustedKey := testHostKey(t)
	unknownKey := testHostKey(t)
	root, gateway := testVerifier(t, trustedKey)

	callback, err := NewHostKeyCallback(root, gateway)
	if err != nil {
		t.Fatal(err)
	}

	if err := callback(
		"192.0.2.10:2222",
		testRemoteAddr(),
		unknownKey,
	); err == nil {
		t.Fatal("expected unknown host key rejection")
	}
}

func TestHostKeyCallbackRejectsWrongAddress(t *testing.T) {
	key := testHostKey(t)
	root, gateway := testVerifier(t, key)

	callback, err := NewHostKeyCallback(root, gateway)
	if err != nil {
		t.Fatal(err)
	}

	if err := callback(
		"192.0.2.11:2222",
		testRemoteAddr(),
		key,
	); err == nil {
		t.Fatal("expected wrong gateway address rejection")
	}
}

func TestHostKeyCallbackRejectsWrongPort(t *testing.T) {
	key := testHostKey(t)
	root, gateway := testVerifier(t, key)

	callback, err := NewHostKeyCallback(root, gateway)
	if err != nil {
		t.Fatal(err)
	}

	if err := callback(
		"192.0.2.10:22",
		testRemoteAddr(),
		key,
	); err == nil {
		t.Fatal("expected wrong gateway port rejection")
	}
}

func TestHostKeyCallbackRejectsChangedKey(t *testing.T) {
	trustedKey := testHostKey(t)
	changedKey := testHostKey(t)
	root, gateway := testVerifier(t, trustedKey)

	callback, err := NewHostKeyCallback(root, gateway)
	if err != nil {
		t.Fatal(err)
	}

	if err := callback(
		"192.0.2.10:2222",
		testRemoteAddr(),
		changedKey,
	); err == nil {
		t.Fatal("expected changed host key rejection")
	}
}

func TestHostKeyCallbackRejectsMissingKnownHosts(t *testing.T) {
	root := t.TempDir()
	enabled := true

	gateway := inventory.Gateway{
		Address:        "192.0.2.10",
		SSHPort:        2222,
		KnownHostsFile: "config/missing",
		Enabled:        &enabled,
	}

	if _, err := NewHostKeyCallback(root, gateway); err == nil {
		t.Fatal("expected missing known_hosts rejection")
	}
}

func TestHostKeyCallbackRejectsDisabledGateway(t *testing.T) {
	disabled := false

	gateway := inventory.Gateway{
		Address: "192.0.2.10",
		SSHPort: 2222,
		Enabled: &disabled,
	}

	if _, err := NewHostKeyCallback(t.TempDir(), gateway); err == nil {
		t.Fatal("expected disabled gateway rejection")
	}
}

func TestHostKeyCallbackRejectsInvalidKnownHosts(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")

	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(
		filepath.Join(configDir, "known_hosts"),
		[]byte("this is not a valid known_hosts entry\n"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	enabled := true
	gateway := inventory.Gateway{
		Address:        "192.0.2.10",
		SSHPort:        2222,
		KnownHostsFile: "config/known_hosts",
		Enabled:        &enabled,
	}

	if _, err := NewHostKeyCallback(root, gateway); err == nil {
		t.Fatal("expected malformed known_hosts rejection")
	}
}

// Stage 5C snapshot validation tests.

func TestHostKeyCallbackRejectsEmptyKnownHosts(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "known_hosts"), nil, 0600); err != nil {
		t.Fatal(err)
	}

	enabled := true
	gateway := inventory.Gateway{
		Address: "192.0.2.10", SSHPort: 2222,
		KnownHostsFile: "config/known_hosts", Enabled: &enabled,
	}
	if _, err := NewHostKeyCallback(root, gateway); err == nil {
		t.Fatal("expected empty known_hosts rejection")
	}
}

func TestHostKeyCallbackRejectsCommentOnlyKnownHosts(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	content := []byte("# trusted gateway keys\n\n   # another comment\n")
	if err := os.WriteFile(filepath.Join(configDir, "known_hosts"), content, 0600); err != nil {
		t.Fatal(err)
	}

	enabled := true
	gateway := inventory.Gateway{
		Address: "192.0.2.10", SSHPort: 2222,
		KnownHostsFile: "config/known_hosts", Enabled: &enabled,
	}
	if _, err := NewHostKeyCallback(root, gateway); err == nil {
		t.Fatal("expected comment-only known_hosts rejection")
	}
}

func TestHostKeyCallbackRejectsOversizedKnownHosts(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	content := make([]byte, maxKnownHostsSize+1)
	for i := range content {
		content[i] = ' '
	}
	if err := os.WriteFile(filepath.Join(configDir, "known_hosts"), content, 0600); err != nil {
		t.Fatal(err)
	}

	enabled := true
	gateway := inventory.Gateway{
		Address: "192.0.2.10", SSHPort: 2222,
		KnownHostsFile: "config/known_hosts", Enabled: &enabled,
	}
	if _, err := NewHostKeyCallback(root, gateway); err == nil {
		t.Fatal("expected oversized known_hosts rejection")
	}
}

func TestHostKeyCallbackUsesLoadedSnapshotAfterSourceChanges(t *testing.T) {
	trustedKey := testHostKey(t)
	replacementKey := testHostKey(t)
	root, gateway := testVerifier(t, trustedKey)

	callback, err := NewHostKeyCallback(root, gateway)
	if err != nil {
		t.Fatal(err)
	}

	sourcePath := filepath.Join(root, "config", "known_hosts")
	replacement := knownhosts.Line([]string{"[192.0.2.10]:2222"}, replacementKey) + "\n"
	if err := os.WriteFile(sourcePath, []byte(replacement), 0600); err != nil {
		t.Fatal(err)
	}

	address := "192.0.2.10:2222"
	if err := callback(address, testRemoteAddr(), trustedKey); err != nil {
		t.Fatalf("callback did not retain original in-memory snapshot: %v", err)
	}
	if err := callback(address, testRemoteAddr(), replacementKey); err == nil {
		t.Fatal("callback unexpectedly trusted key added after snapshot creation")
	}
}

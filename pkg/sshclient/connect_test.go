package sshclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Lifailon/ssh-bot/pkg/env"
	"github.com/Lifailon/ssh-bot/pkg/inventory"
	"golang.org/x/crypto/ssh"
)

func startLocalSSHServer(t *testing.T, expectedPassword string) (net.Listener, ssh.Signer) {
	t.Helper()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}

	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("create server signer: %v", err)
	}

	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if meta.User() != "testuser" || string(password) != expectedPassword {
				return nil, fmt.Errorf("authentication rejected")
			}
			return nil, nil
		},
	}
	serverConfig.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	t.Cleanup(func() {
		_ = listener.Close()
	})

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}

		serverConn, channels, requests, handshakeErr := ssh.NewServerConn(conn, serverConfig)
		if handshakeErr != nil {
			_ = conn.Close()
			return
		}

		go ssh.DiscardRequests(requests)

		go func() {
			for channel := range channels {
				_ = channel.Reject(ssh.UnknownChannelType, "not supported")
			}
		}()

		_ = serverConn.Wait()
		_ = serverConn.Close()
	}()

	return listener, signer
}

func createConnectTestConfig(t *testing.T, password string) *env.Env {
	t.Helper()

	path := filepath.Join(t.TempDir(), "test.env")

	content := "TELEGRAM_BOT_TOKEN=test-token-for-local-tests\n" +
		"TELEGRAM_ADMIN_IDS=123456\n" +
		"GW01_AUTH_PASSWORD=" + password + "\n" +
		"SSH_CONNECT_TIMEOUT=3\n"

	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatalf("write test environment: %v", err)
	}

	config := &env.Env{}
	if err := config.Load(path); err != nil {
		t.Fatalf("load test environment: %v", err)
	}

	return config
}

func createKnownHostsFile(t *testing.T, root string, port int, signer ssh.Signer) {
	t.Helper()

	key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	line := fmt.Sprintf("[127.0.0.1]:%d %s\n", port, key)

	path := filepath.Join(root, "known_hosts")
	if err := os.WriteFile(path, []byte(line), 0600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}
}

func createTestGateway(port int) inventory.Gateway {
	enabled := true

	return inventory.Gateway{
		GatewayID:      "TEST-GW",
		Address:        "127.0.0.1",
		SSHPort:        port,
		SSHUsername:    "testuser",
		AuthReference:  "GW01_AUTH",
		KnownHostsFile: "known_hosts",
		Enabled:        &enabled,
	}
}

func TestConnectGatewaySuccess(t *testing.T) {
	listener, signer := startLocalSSHServer(t, "correct-password")
	port := listener.Addr().(*net.TCPAddr).Port
	root := t.TempDir()

	createKnownHostsFile(t, root, port, signer)
	config := createConnectTestConfig(t, "correct-password")

	client, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
	if err != nil {
		t.Fatalf("expected successful connection: %v", err)
	}
	if client == nil {
		t.Fatal("expected non-nil SSH client")
	}
	_ = client.Close()
}

func TestConnectGatewayWrongPassword(t *testing.T) {
	listener, signer := startLocalSSHServer(t, "correct-password")
	port := listener.Addr().(*net.TCPAddr).Port
	root := t.TempDir()

	createKnownHostsFile(t, root, port, signer)
	config := createConnectTestConfig(t, "wrong-password")

	client, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
	if err == nil {
		t.Fatal("expected authentication failure")
	}
	if client != nil {
		_ = client.Close()
		t.Fatal("client must be nil after authentication failure")
	}
}

func TestConnectGatewayUnknownHostKey(t *testing.T) {
	listener, _ := startLocalSSHServer(t, "correct-password")
	port := listener.Addr().(*net.TCPAddr).Port
	root := t.TempDir()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate unrelated key: %v", err)
	}
	unrelatedSigner, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("create unrelated signer: %v", err)
	}

	createKnownHostsFile(t, root, port, unrelatedSigner)
	config := createConnectTestConfig(t, "correct-password")

	client, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
	if err == nil {
		t.Fatal("expected host-key verification failure")
	}
	if client != nil {
		_ = client.Close()
		t.Fatal("client must be nil after host-key failure")
	}
}

func TestConnectGatewayDisabled(t *testing.T) {
	config := createConnectTestConfig(t, "correct-password")
	gateway := createTestGateway(22)
	disabled := false
	gateway.Enabled = &disabled

	client, err := ConnectGateway(context.Background(), t.TempDir(), gateway, config)
	if err == nil {
		t.Fatal("expected disabled gateway rejection")
	}
	if client != nil {
		_ = client.Close()
		t.Fatal("client must be nil for disabled gateway")
	}
}

func TestConnectGatewayCanceledContext(t *testing.T) {
	config := createConnectTestConfig(t, "correct-password")
	gateway := createTestGateway(22)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	client, err := ConnectGateway(ctx, t.TempDir(), gateway, config)
	if err == nil {
		t.Fatal("expected canceled context rejection")
	}
	if client != nil {
		_ = client.Close()
		t.Fatal("client must be nil for canceled context")
	}
}

func TestConnectGatewayHandshakeTimeout(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	port := listener.Addr().(*net.TCPAddr).Port
	accepted := make(chan net.Conn, 1)

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()

	root := t.TempDir()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}

	createKnownHostsFile(t, root, port, signer)

	config := createConnectTestConfig(t, "correct-password")
	config.SSH_CONNECT_TIMEOUT = "1"

	start := time.Now()
	client, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
	elapsed := time.Since(start)

	if client != nil {
		_ = client.Close()
		t.Fatal("client must be nil after handshake timeout")
	}
	if err == nil {
		t.Fatal("expected handshake timeout")
	}
	if elapsed > 4*time.Second {
		t.Fatalf("handshake timeout took too long: %v", elapsed)
	}

	select {
	case conn := <-accepted:
		_ = conn.Close()
	default:
	}
}

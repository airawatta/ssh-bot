package sshclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func newTestSigner(t *testing.T, kind string) ssh.Signer {
	t.Helper()

	var key any

	switch kind {
	case "ed25519":
		_, privateKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ed25519 key: %v", err)
		}
		key = privateKey
	case "ecdsa":
		privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate ecdsa key: %v", err)
		}
		key = privateKey
	case "rsa":
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate rsa key: %v", err)
		}
		key = privateKey
	default:
		t.Fatalf("unsupported test key kind %q", kind)
	}

	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatalf("create %s signer: %v", kind, err)
	}
	return signer
}

// startMultiKeySSHServer starts a one-connection SSH server that offers
// every supplied host key, like an sshd configured with several key types.
func startMultiKeySSHServer(
	t *testing.T,
	expectedPassword string,
	hostKeys ...ssh.Signer,
) net.Listener {
	t.Helper()

	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if meta.User() != "testuser" || string(password) != expectedPassword {
				return nil, fmt.Errorf("authentication rejected")
			}
			return nil, nil
		},
	}
	for _, hostKey := range hostKeys {
		serverConfig.AddHostKey(hostKey)
	}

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

	return listener
}

// A server that offers ECDSA, RSA and ED25519 host keys must still be
// accepted when known_hosts pins only the ED25519 key. This mirrors a
// typical sshd and a known_hosts file created by OpenSSH.
func TestConnectGatewayMultiHostKeyServerPinnedEd25519(t *testing.T) {
	edSigner := newTestSigner(t, "ed25519")
	ecSigner := newTestSigner(t, "ecdsa")
	rsaSigner := newTestSigner(t, "rsa")

	listener := startMultiKeySSHServer(t, "correct-password", ecSigner, rsaSigner, edSigner)
	port := listener.Addr().(*net.TCPAddr).Port
	root := t.TempDir()

	createKnownHostsFile(t, root, port, edSigner)
	config := createConnectTestConfig(t, "correct-password")

	client, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
	if err != nil {
		t.Fatalf("expected connection with pinned ed25519 host key: %v", err)
	}
	_ = client.Close()
}

// A server that offers only a key type that is not pinned must be rejected.
func TestConnectGatewayServerWithoutPinnedKeyTypeRejected(t *testing.T) {
	edSigner := newTestSigner(t, "ed25519")
	ecSigner := newTestSigner(t, "ecdsa")

	listener := startMultiKeySSHServer(t, "correct-password", ecSigner)
	port := listener.Addr().(*net.TCPAddr).Port
	root := t.TempDir()

	createKnownHostsFile(t, root, port, edSigner)
	config := createConnectTestConfig(t, "correct-password")

	client, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
	if err == nil {
		_ = client.Close()
		t.Fatal("expected rejection when server offers only an unpinned key type")
	}
}

// A different ED25519 key than the pinned one must be rejected even when
// the server also offers other key types.
func TestConnectGatewayChangedEd25519KeyRejectedWithMultipleKeys(t *testing.T) {
	pinned := newTestSigner(t, "ed25519")
	serverEd := newTestSigner(t, "ed25519")
	ecSigner := newTestSigner(t, "ecdsa")

	listener := startMultiKeySSHServer(t, "correct-password", ecSigner, serverEd)
	port := listener.Addr().(*net.TCPAddr).Port
	root := t.TempDir()

	createKnownHostsFile(t, root, port, pinned)
	config := createConnectTestConfig(t, "correct-password")

	client, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
	if err == nil {
		_ = client.Close()
		t.Fatal("expected rejection for a changed ed25519 host key")
	}
}

// Errors returned to callers are logged by the application layer, so they
// must never contain the configured gateway password.
func TestConnectGatewayErrorsDoNotContainPassword(t *testing.T) {
	const secret = "s3cret-Pa55-do-not-leak"

	t.Run("wrong password", func(t *testing.T) {
		edSigner := newTestSigner(t, "ed25519")
		listener := startMultiKeySSHServer(t, "another-password", edSigner)
		port := listener.Addr().(*net.TCPAddr).Port
		root := t.TempDir()

		createKnownHostsFile(t, root, port, edSigner)
		config := createConnectTestConfig(t, secret)

		_, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
		if err == nil {
			t.Fatal("expected authentication failure")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks the gateway password: %q", err.Error())
		}
	})

	t.Run("host key rejected", func(t *testing.T) {
		serverSigner := newTestSigner(t, "ed25519")
		otherSigner := newTestSigner(t, "ed25519")
		listener := startMultiKeySSHServer(t, secret, serverSigner)
		port := listener.Addr().(*net.TCPAddr).Port
		root := t.TempDir()

		createKnownHostsFile(t, root, port, otherSigner)
		config := createConnectTestConfig(t, secret)

		_, err := ConnectGateway(context.Background(), root, createTestGateway(port), config)
		if err == nil {
			t.Fatal("expected host-key rejection")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaks the gateway password: %q", err.Error())
		}
	})
}

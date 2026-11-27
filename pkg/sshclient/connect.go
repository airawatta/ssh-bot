package sshclient

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Lifailon/ssh-bot/pkg/env"
	"github.com/Lifailon/ssh-bot/pkg/inventory"
	"golang.org/x/crypto/ssh"
)

func logSSHDiagnostic(category string) {
	log.Printf("[SSH_DIAGNOSTIC] category=%s", category)
}

// pinnedHostKeyAlgorithms restricts host-key negotiation to the key type
// recorded in the gateway known_hosts file. x/crypto prefers ECDSA and RSA
// over ED25519 by default, so a server offering several key types would
// otherwise present a key type that known_hosts does not contain and be
// rejected even though the pinned key is correct. Narrowing the list keeps
// verification strict: any other key type fails closed. If a gateway moves
// to a different key type, update known_hosts and this list together.
var pinnedHostKeyAlgorithms = []string{
	ssh.KeyAlgoED25519,
}

// ConnectGateway establishes one authenticated SSH connection to an
// inventory-approved gateway using password authentication and strict
// known_hosts verification.
//
// This function does not open a shell, create a PTY, or execute commands.
func ConnectGateway(
	ctx context.Context,
	projectRoot string,
	gateway inventory.Gateway,
	config *env.Env,
) (*ssh.Client, error) {
	if ctx == nil {
		return nil, fmt.Errorf("SSH connection context is required")
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			logSSHDiagnostic("SSH_TIMEOUT")
			return nil, fmt.Errorf("SSH connection timeout")
		}
		logSSHDiagnostic("SSH_CANCELED")
		return nil, fmt.Errorf("SSH connection canceled")
	}
	if config == nil {
		return nil, fmt.Errorf("SSH configuration is required")
	}
	if gateway.Enabled == nil || !*gateway.Enabled {
		return nil, fmt.Errorf("gateway is disabled")
	}

	ip := net.ParseIP(strings.TrimSpace(gateway.Address))
	if ip == nil {
		return nil, fmt.Errorf("gateway address must be a valid IP")
	}
	if gateway.SSHPort < 1 || gateway.SSHPort > 65535 {
		return nil, fmt.Errorf("invalid gateway SSH port")
	}
	if strings.TrimSpace(gateway.SSHUsername) == "" {
		return nil, fmt.Errorf("gateway SSH username is required")
	}

	timeoutSeconds, err := strconv.Atoi(strings.TrimSpace(config.SSH_CONNECT_TIMEOUT))
	if err != nil || timeoutSeconds < 1 || timeoutSeconds > 300 {
		return nil, fmt.Errorf("invalid SSH connection timeout")
	}
	timeout := time.Duration(timeoutSeconds) * time.Second

	password, err := config.ResolveGatewayPassword(gateway.AuthReference)
	if err != nil {
		return nil, fmt.Errorf("gateway credentials are unavailable")
	}

	hostKeyCallback, err := NewHostKeyCallback(projectRoot, gateway)
	if err != nil {
		return nil, fmt.Errorf("gateway host-key verification setup failed: %w", err)
	}

	address := net.JoinHostPort(ip.String(), strconv.Itoa(gateway.SSHPort))

	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			logSSHDiagnostic("SSH_TIMEOUT")
			return nil, fmt.Errorf("SSH connection timeout")
		}
		if ctx.Err() != nil {
			logSSHDiagnostic("SSH_CANCELED")
			return nil, fmt.Errorf("SSH connection canceled")
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			logSSHDiagnostic("SSH_TIMEOUT")
			return nil, fmt.Errorf("SSH connection timeout")
		}
		logSSHDiagnostic("TCP_DIAL_FAILED")
		return nil, fmt.Errorf("SSH gateway connection failed")
	}

	closeConn := func() {
		_ = conn.Close()
	}

	deadline := time.Now().Add(timeout)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}

	if err := conn.SetDeadline(deadline); err != nil {
		closeConn()
		return nil, fmt.Errorf("SSH connection deadline setup failed")
	}

	// Interrupt an in-progress SSH handshake immediately when the context
	// is canceled. The mutex prevents a late cancellation callback from
	// re-applying a deadline after the handshake has completed.
	var deadlineMu sync.Mutex
	handshakeActive := true

	stopCancellation := context.AfterFunc(ctx, func() {
		deadlineMu.Lock()
		defer deadlineMu.Unlock()

		if handshakeActive {
			_ = conn.SetDeadline(time.Now())
		}
	})

	var hostKeyMu sync.Mutex
	hostKeyRejected := false
	diagnosticHostKeyCallback := func(
		hostname string,
		remote net.Addr,
		key ssh.PublicKey,
	) error {
		callbackErr := hostKeyCallback(hostname, remote, key)
		if callbackErr != nil {
			hostKeyMu.Lock()
			hostKeyRejected = true
			hostKeyMu.Unlock()
		}
		return callbackErr
	}

	clientConfig := &ssh.ClientConfig{
		User: gateway.SSHUsername,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
		},
		HostKeyCallback:   diagnosticHostKeyCallback,
		HostKeyAlgorithms: pinnedHostKeyAlgorithms,
		Timeout:           timeout,
	}

	clientConn, channels, requests, handshakeErr := ssh.NewClientConn(
		conn,
		address,
		clientConfig,
	)

	deadlineMu.Lock()
	handshakeActive = false
	clearErr := conn.SetDeadline(time.Time{})
	deadlineMu.Unlock()

	stopCancellation()

	if handshakeErr != nil {
		closeConn()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			logSSHDiagnostic("SSH_TIMEOUT")
			return nil, fmt.Errorf("SSH connection timeout")
		}
		if ctx.Err() != nil {
			logSSHDiagnostic("SSH_CANCELED")
			return nil, fmt.Errorf("SSH connection canceled")
		}
		var netErr net.Error
		if errors.As(handshakeErr, &netErr) && netErr.Timeout() {
			logSSHDiagnostic("SSH_TIMEOUT")
			return nil, fmt.Errorf("SSH connection timeout")
		}
		hostKeyMu.Lock()
		rejected := hostKeyRejected
		hostKeyMu.Unlock()
		if rejected {
			logSSHDiagnostic("HOST_KEY_REJECTED")
		} else {
			logSSHDiagnostic("SSH_HANDSHAKE_FAILED")
		}
		return nil, fmt.Errorf("SSH authentication or host-key verification failed")
	}

	if clearErr != nil {
		closeConn()
		return nil, fmt.Errorf("SSH connection deadline cleanup failed")
	}

	if err := ctx.Err(); err != nil {
		closeConn()
		if errors.Is(err, context.DeadlineExceeded) {
			logSSHDiagnostic("SSH_TIMEOUT")
			return nil, fmt.Errorf("SSH connection timeout")
		}
		logSSHDiagnostic("SSH_CANCELED")
		return nil, fmt.Errorf("SSH connection canceled")
	}

	return ssh.NewClient(clientConn, channels, requests), nil
}

package sshclient

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Lifailon/ssh-bot/pkg/inventory"
)

const maxKnownHostsSize int64 = 1 << 20

// loadKnownHostsSnapshot reads a bounded snapshot from one opened file handle.
// The returned callback owns an in-memory database parsed from the snapshot.
func loadKnownHostsSnapshot(
	projectRoot string,
	relativePath string,
) (ssh.HostKeyCallback, error) {
	path, err := inventory.ResolveKnownHostsPath(projectRoot, relativePath)
	if err != nil {
		return nil, fmt.Errorf("resolve gateway known_hosts: %w", err)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open gateway known_hosts: %w", err)
	}
	defer file.Close()

	before, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened known_hosts: %w", err)
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("opened known_hosts is not a regular file")
	}
	if before.Size() > maxKnownHostsSize {
		return nil, fmt.Errorf("known_hosts exceeds 1 MiB limit")
	}

	// Resolve the configured path again after opening. Confirm that the
	// current in-project target is the same file represented by our handle.
	recheckedPath, err := inventory.ResolveKnownHostsPath(projectRoot, relativePath)
	if err != nil {
		return nil, fmt.Errorf("revalidate gateway known_hosts path: %w", err)
	}

	pathInfo, err := os.Stat(recheckedPath)
	if err != nil {
		return nil, fmt.Errorf("stat revalidated known_hosts: %w", err)
	}
	if !os.SameFile(before, pathInfo) {
		return nil, fmt.Errorf("known_hosts target changed during open")
	}

	content, err := io.ReadAll(io.LimitReader(file, maxKnownHostsSize+1))
	if err != nil {
		return nil, fmt.Errorf("read known_hosts snapshot: %w", err)
	}
	if int64(len(content)) > maxKnownHostsSize {
		return nil, fmt.Errorf("known_hosts exceeds 1 MiB limit")
	}

	after, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("restat opened known_hosts: %w", err)
	}
	if !os.SameFile(before, after) ||
		before.Size() != after.Size() ||
		!before.ModTime().Equal(after.ModTime()) {
		return nil, fmt.Errorf("known_hosts changed while being read")
	}

	finalPath, err := inventory.ResolveKnownHostsPath(projectRoot, relativePath)
	if err != nil {
		return nil, fmt.Errorf("final known_hosts path validation: %w", err)
	}
	finalInfo, err := os.Stat(finalPath)
	if err != nil {
		return nil, fmt.Errorf("final known_hosts stat: %w", err)
	}
	if !os.SameFile(after, finalInfo) {
		return nil, fmt.Errorf("known_hosts target changed during read")
	}

	if len(bytes.TrimSpace(content)) == 0 {
		return nil, fmt.Errorf("known_hosts contains no entries")
	}

	// Reject empty/comment-only files. The official knownhosts parser below
	// remains responsible for validating the actual OpenSSH entry syntax.
	hasCandidate := false
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) > 0 && line[0] != '#' {
			hasCandidate = true
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan known_hosts snapshot: %w", err)
	}
	if !hasCandidate {
		return nil, fmt.Errorf("known_hosts contains no host-key entries")
	}

	snapshot, err := os.CreateTemp("", "noc-ssh-known-hosts-*")
	if err != nil {
		return nil, fmt.Errorf("create known_hosts snapshot: %w", err)
	}
	snapshotPath := snapshot.Name()
	removeSnapshot := func() error {
		if err := os.Remove(snapshotPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	n, writeErr := snapshot.Write(content)
	if writeErr == nil && n != len(content) {
		writeErr = io.ErrShortWrite
	}
	if writeErr == nil {
		writeErr = snapshot.Sync()
	}
	closeErr := snapshot.Close()

	if writeErr != nil {
		_ = removeSnapshot()
		return nil, fmt.Errorf("write known_hosts snapshot: %w", writeErr)
	}
	if closeErr != nil {
		_ = removeSnapshot()
		return nil, fmt.Errorf("close known_hosts snapshot: %w", closeErr)
	}

	callback, parseErr := knownhosts.New(snapshotPath)
	removeErr := removeSnapshot()

	if parseErr != nil {
		return nil, fmt.Errorf("parse known_hosts snapshot: %w", parseErr)
	}
	if removeErr != nil {
		return nil, fmt.Errorf("remove temporary known_hosts snapshot: %w", removeErr)
	}

	return callback, nil
}

// NewHostKeyCallback creates a strict host-key verifier for an
// inventory-approved gateway. It does not establish a network connection.
func NewHostKeyCallback(
	projectRoot string,
	gateway inventory.Gateway,
) (ssh.HostKeyCallback, error) {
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

	knownHostsCallback, err := loadKnownHostsSnapshot(
		projectRoot,
		gateway.KnownHostsFile,
	)
	if err != nil {
		return nil, err
	}

	expectedAddress := net.JoinHostPort(
		ip.String(),
		strconv.Itoa(gateway.SSHPort),
	)

	return func(
		address string,
		remote net.Addr,
		key ssh.PublicKey,
	) error {
		if remote == nil {
			return fmt.Errorf("SSH remote address is nil")
		}

		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("invalid SSH peer address: %w", err)
		}

		peerIP := net.ParseIP(host)
		if peerIP == nil ||
			peerIP.String() != ip.String() ||
			port != strconv.Itoa(gateway.SSHPort) {
			return fmt.Errorf("SSH peer does not match approved gateway")
		}

		return knownHostsCallback(expectedAddress, remote, key)
	}, nil
}

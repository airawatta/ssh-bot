package session

import (
	"context"
	"fmt"
	"strings"

	"github.com/Lifailon/ssh-bot/pkg/env"
	"github.com/Lifailon/ssh-bot/pkg/inventory"
	"github.com/Lifailon/ssh-bot/pkg/sshclient"
	"golang.org/x/crypto/ssh"
)

type gatewayConnectFunc func(
	ctx context.Context,
	projectRoot string,
	gateway inventory.Gateway,
	config *env.Env,
) (*ssh.Client, error)

type SSHConnector struct {
	projectRoot string
	config      *env.Env
	connect     gatewayConnectFunc
}

func NewSSHConnector(
	projectRoot string,
	config *env.Env,
) (*SSHConnector, error) {
	projectRoot = strings.TrimSpace(projectRoot)
	if projectRoot == "" {
		return nil, fmt.Errorf("project root is required")
	}
	if config == nil {
		return nil, fmt.Errorf("environment config is required")
	}

	return &SSHConnector{
		projectRoot: projectRoot,
		config:      config,
		connect:     sshclient.ConnectGateway,
	}, nil
}

func (c *SSHConnector) Connect(
	ctx context.Context,
	gateway inventory.Gateway,
) (SSHClient, error) {
	if c == nil {
		return nil, fmt.Errorf("SSH connector is nil")
	}
	if ctx == nil {
		return nil, fmt.Errorf("SSH connection context is required")
	}
	if c.connect == nil {
		return nil, fmt.Errorf("SSH connect function is not configured")
	}

	client, err := c.connect(
		ctx,
		c.projectRoot,
		gateway,
		c.config,
	)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, fmt.Errorf("SSH connection returned nil client")
	}

	return client, nil
}

func newSSHConnectorWithFunc(
	projectRoot string,
	config *env.Env,
	connect gatewayConnectFunc,
) (*SSHConnector, error) {
	connector, err := NewSSHConnector(projectRoot, config)
	if err != nil {
		return nil, err
	}
	if connect == nil {
		return nil, fmt.Errorf("SSH connect function is required")
	}

	connector.connect = connect
	return connector, nil
}

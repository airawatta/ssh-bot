package session

import (
	"context"
	"errors"
	"testing"

	"github.com/Lifailon/ssh-bot/pkg/env"
	"github.com/Lifailon/ssh-bot/pkg/inventory"
	"golang.org/x/crypto/ssh"
)

var _ Connector = (*SSHConnector)(nil)

func TestNewSSHConnectorValidation(t *testing.T) {
	config := &env.Env{}

	tests := []struct {
		name        string
		projectRoot string
		config      *env.Env
		wantErr     bool
	}{
		{
			name:        "valid",
			projectRoot: `C:\NOC-SSH-Bot\work`,
			config:      config,
		},
		{
			name:        "empty project root",
			projectRoot: "",
			config:      config,
			wantErr:     true,
		},
		{
			name:        "whitespace project root",
			projectRoot: "   ",
			config:      config,
			wantErr:     true,
		},
		{
			name:        "nil config",
			projectRoot: `C:\NOC-SSH-Bot\work`,
			config:      nil,
			wantErr:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			connector, err := NewSSHConnector(tt.projectRoot, tt.config)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error")
				}
				if connector != nil {
					t.Fatalf("expected nil connector, got %#v", connector)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if connector == nil {
				t.Fatalf("expected connector")
			}
		})
	}
}

func TestSSHConnectorConnectForwardsDependencies(t *testing.T) {
	ctx := context.WithValue(context.Background(), struct{}{}, "test")
	config := &env.Env{}
	gateway := inventory.Gateway{
		GatewayID:     "GW01",
		Address:       "10.60.190.16",
		SSHPort:       22,
		SSHUsername:   "830009",
		AuthReference: "GW01_AUTH",
		Enabled:       boolPtr(true),
	}

	var (
		gotCtx         context.Context
		gotProjectRoot string
		gotGateway     inventory.Gateway
		gotConfig      *env.Env
	)

	sentinelErr := errors.New("sentinel")

	connector, err := newSSHConnectorWithFunc(
		`C:\NOC-SSH-Bot\work`,
		config,
		func(
			got context.Context,
			projectRoot string,
			target inventory.Gateway,
			cfg *env.Env,
		) (*ssh.Client, error) {
			gotCtx = got
			gotProjectRoot = projectRoot
			gotGateway = target
			gotConfig = cfg

			return nil, sentinelErr
		},
	)
	if err != nil {
		t.Fatalf("unexpected constructor error: %v", err)
	}

	_, err = connector.Connect(ctx, gateway)
	if !errors.Is(err, sentinelErr) {
		t.Fatalf("expected sentinel error, got %v", err)
	}

	if gotCtx != ctx {
		t.Fatalf("context was not forwarded")
	}
	if gotProjectRoot != `C:\NOC-SSH-Bot\work` {
		t.Fatalf("unexpected project root: %q", gotProjectRoot)
	}
	if gotGateway != gateway {
		t.Fatalf("gateway was not forwarded")
	}
	if gotConfig != config {
		t.Fatalf("config was not forwarded")
	}
}

func TestSSHConnectorConnectPropagatesError(t *testing.T) {
	wantErr := errors.New("connect failed")

	connector, err := newSSHConnectorWithFunc(
		`C:\NOC-SSH-Bot\work`,
		&env.Env{},
		func(
			context.Context,
			string,
			inventory.Gateway,
			*env.Env,
		) (*ssh.Client, error) {
			return nil, wantErr
		},
	)
	if err != nil {
		t.Fatalf("unexpected constructor error: %v", err)
	}

	_, err = connector.Connect(context.Background(), inventory.Gateway{})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
}

func TestSSHConnectorConnectValidation(t *testing.T) {
	tests := []struct {
		name      string
		connector *SSHConnector
		ctx       context.Context
		wantErr   string
	}{
		{
			name:      "nil connector",
			connector: nil,
			ctx:       context.Background(),
			wantErr:   "SSH connector is nil",
		},
		{
			name: "nil context",
			connector: &SSHConnector{
				projectRoot: `C:\NOC-SSH-Bot\work`,
				config:      &env.Env{},
			},
			ctx:     nil,
			wantErr: "SSH connection context is required",
		},
		{
			name: "nil connect function",
			connector: &SSHConnector{
				projectRoot: `C:\NOC-SSH-Bot\work`,
				config:      &env.Env{},
			},
			ctx:     context.Background(),
			wantErr: "SSH connect function is not configured",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.connector.Connect(tt.ctx, inventory.Gateway{})
			if err == nil {
				t.Fatalf("expected error")
			}
			if err.Error() != tt.wantErr {
				t.Fatalf("expected %q, got %q", tt.wantErr, err.Error())
			}
		})
	}
}

func TestSSHConnectorRejectsNilClient(t *testing.T) {
	connector, err := newSSHConnectorWithFunc(
		`C:\NOC-SSH-Bot\work`,
		&env.Env{},
		func(
			context.Context,
			string,
			inventory.Gateway,
			*env.Env,
		) (*ssh.Client, error) {
			return nil, nil
		},
	)
	if err != nil {
		t.Fatalf("unexpected constructor error: %v", err)
	}

	_, err = connector.Connect(context.Background(), inventory.Gateway{})
	if err == nil {
		t.Fatalf("expected nil-client error")
	}
	if err.Error() != "SSH connection returned nil client" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSSHConnectorWithFuncValidation(t *testing.T) {
	_, err := newSSHConnectorWithFunc(
		`C:\NOC-SSH-Bot\work`,
		&env.Env{},
		nil,
	)
	if err == nil {
		t.Fatalf("expected nil connect function error")
	}
	if err.Error() != "SSH connect function is required" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func boolPtr(value bool) *bool {
	return &value
}

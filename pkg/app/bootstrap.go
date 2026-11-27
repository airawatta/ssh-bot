package app

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Lifailon/ssh-bot/pkg/env"
	"github.com/Lifailon/ssh-bot/pkg/inventory"
	"github.com/Lifailon/ssh-bot/pkg/session"
)

const InventoryPath = "data/inventory/inventory-v1.json"

// Runtime owns the application dependencies created during bootstrap.
// It does not start Telegram polling or establish network connections.
type Runtime struct {
	Config   *env.Env
	Resolver *inventory.Resolver
	Sessions *session.Manager
}

// Bootstrap loads configuration and inventory, then constructs the
// SSH connector and session manager. No gateway connection is attempted.
func Bootstrap(projectRoot string) (*Runtime, error) {
	projectRoot = strings.TrimSpace(projectRoot)
	if projectRoot == "" {
		return nil, fmt.Errorf("project root is required")
	}

	root, err := filepath.Abs(projectRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve project root: %w", err)
	}

	configuration := &env.Env{}
	envPath := filepath.Join(root, ".env")
	if err := configuration.Load(envPath); err != nil {
		return nil, fmt.Errorf("load application configuration: %w", err)
	}

	resolver, err := inventory.LoadResolver(root, InventoryPath)
	if err != nil {
		return nil, fmt.Errorf("load device inventory: %w", err)
	}

	connector, err := sessionConnector(root, configuration)
	if err != nil {
		return nil, fmt.Errorf("initialize SSH connector: %w", err)
	}

	manager, err := session.NewManager(
		resolver,
		connector,
		session.ManagerConfig{
			MaxActiveSessions:   configuration.MAX_ACTIVE_SESSIONS,
			MaxSessionsPerAdmin: configuration.MAX_SESSIONS_PER_ADMIN,
			IdleTimeout:         configuration.SESSION_IDLE_TIMEOUT,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("initialize session manager: %w", err)
	}

	return &Runtime{
		Config:   configuration,
		Resolver: resolver,
		Sessions: manager,
	}, nil
}

// Close releases all session-manager resources.
func (r *Runtime) Close() error {
	if r == nil || r.Sessions == nil {
		return nil
	}
	return r.Sessions.Close()
}

func sessionConnector(
	projectRoot string,
	configuration *env.Env,
) (session.Connector, error) {
	return session.NewSSHConnector(projectRoot, configuration)
}

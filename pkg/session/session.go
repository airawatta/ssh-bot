package session

import (
	"context"
	"time"

	"github.com/Lifailon/ssh-bot/pkg/inventory"
)

// State represents the lifecycle state of one device session.
type State string

const (
	StateConnecting State = "CONNECTING"
	StateActive     State = "ACTIVE"
	StateClosing    State = "CLOSING"
	StateClosed     State = "CLOSED"
)

// SSHClient is the minimum SSH client contract owned by Session Manager.
type SSHClient interface {
	Close() error
}

// Connector establishes an SSH connection to an approved gateway.
type Connector interface {
	Connect(
		ctx context.Context,
		gateway inventory.Gateway,
	) (SSHClient, error)
}

// ConnectorFunc adapts a function to Connector.
type ConnectorFunc func(
	ctx context.Context,
	gateway inventory.Gateway,
) (SSHClient, error)

func (f ConnectorFunc) Connect(
	ctx context.Context,
	gateway inventory.Gateway,
) (SSHClient, error) {
	return f(ctx, gateway)
}

// Session contains private runtime state for one device connection.
type Session struct {
	id             string
	adminID        int64
	siteID         string
	deviceName     string
	managementIP   string
	gatewayID      string
	state          State
	createdAt      time.Time
	lastActivityAt time.Time
	closedAt       time.Time
	client         SSHClient
	connectCancel  context.CancelFunc
}

// SessionInfo is a detached snapshot safe to return to callers.
// It excludes SSH clients, credentials, and internal resources.
type SessionInfo struct {
	ID             string
	AdminID        int64
	SiteID         string
	DeviceName     string
	ManagementIP   string
	GatewayID      string
	State          State
	CreatedAt      time.Time
	LastActivityAt time.Time
	ClosedAt       time.Time
}

// info returns a snapshot. The manager lock must be held by the caller.
func (s *Session) info() SessionInfo {
	if s == nil {
		return SessionInfo{}
	}

	return SessionInfo{
		ID:             s.id,
		AdminID:        s.adminID,
		SiteID:         s.siteID,
		DeviceName:     s.deviceName,
		ManagementIP:   s.managementIP,
		GatewayID:      s.gatewayID,
		State:          s.state,
		CreatedAt:      s.createdAt,
		LastActivityAt: s.lastActivityAt,
		ClosedAt:       s.closedAt,
	}
}

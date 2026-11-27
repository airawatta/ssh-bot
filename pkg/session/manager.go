package session

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Lifailon/ssh-bot/pkg/inventory"
)

type Resolver interface {
	ResolveBySiteID(siteID string) (inventory.DeviceTarget, error)
}

type ManagerConfig struct {
	MaxActiveSessions   int
	MaxSessionsPerAdmin int
	IdleTimeout         time.Duration
	ReapInterval        time.Duration
}

type Manager struct {
	mu        sync.Mutex
	resolver  Resolver
	connector Connector
	config    ManagerConfig

	sessions map[string]*Session
	bySite   map[string]string

	closed bool

	closeDone chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

func NewManager(
	resolver Resolver,
	connector Connector,
	config ManagerConfig,
) (*Manager, error) {
	if resolver == nil {
		return nil, ErrInvalidResolver
	}
	if connector == nil {
		return nil, ErrInvalidConnector
	}
	if config.MaxActiveSessions < 1 ||
		config.MaxSessionsPerAdmin < 1 ||
		config.MaxSessionsPerAdmin > config.MaxActiveSessions {
		return nil, ErrInvalidSessionLimit
	}
	if config.IdleTimeout <= 0 {
		return nil, ErrInvalidIdleTimeout
	}
	if config.ReapInterval <= 0 {
		config.ReapInterval = time.Second
	}

	ctx, cancel := context.WithCancel(context.Background())

	m := &Manager{
		resolver:  resolver,
		connector: connector,
		config:    config,
		sessions:  make(map[string]*Session),
		bySite:    make(map[string]string),
		ctx:       ctx,
		cancel:    cancel,
		closeDone: make(chan struct{}),
	}

	m.wg.Add(1)
	go m.reaper()

	return m, nil
}

func newSessionID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate session ID: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func (m *Manager) reserve(
	session *Session,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.closed {
		return ErrManagerClosed
	}

	if len(m.sessions) >= m.config.MaxActiveSessions {
		return ErrSessionLimitGlobal
	}

	adminCount := 0
	for _, existing := range m.sessions {
		if existing.adminID == session.adminID {
			adminCount++
		}
	}

	if adminCount >= m.config.MaxSessionsPerAdmin {
		return ErrSessionLimitAdmin
	}

	if _, exists := m.bySite[session.siteID]; exists {
		return ErrDeviceSessionExists
	}

	m.wg.Add(1)
	m.sessions[session.id] = session
	m.bySite[session.siteID] = session.id

	return nil
}

func (m *Manager) removeLocked(
	s *Session,
) (SSHClient, context.CancelFunc) {
	if s == nil || s.state == StateClosed {
		return nil, nil
	}

	s.state = StateClosing

	delete(m.sessions, s.id)
	if m.bySite[s.siteID] == s.id {
		delete(m.bySite, s.siteID)
	}

	client := s.client
	cancel := s.connectCancel

	s.client = nil
	s.connectCancel = nil
	s.closedAt = time.Now()
	s.state = StateClosed

	return client, cancel
}

// reaper periodically removes sessions that have exceeded the idle timeout.
func (m *Manager) reaper() {
	defer m.wg.Done()

	ticker := time.NewTicker(m.config.ReapInterval)
	defer ticker.Stop()

	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-ticker.C:
			m.expireIdle(now)
		}
	}
}

// expireIdle removes expired active sessions while holding the manager lock.
// SSH clients are closed after releasing the lock.
func (m *Manager) expireIdle(now time.Time) {
	var clients []SSHClient

	m.mu.Lock()

	if m.closed {
		m.mu.Unlock()
		return
	}

	for _, s := range m.sessions {
		if s.state != StateActive {
			continue
		}

		if now.Sub(s.lastActivityAt) < m.config.IdleTimeout {
			continue
		}

		client, cancel := m.removeLocked(s)

		if cancel != nil {
			cancel()
		}
		if client != nil {
			clients = append(clients, client)
		}
	}

	m.mu.Unlock()

	for _, client := range clients {
		_ = client.Close()
	}
}

// Open resolves an inventory target and creates one persistent SSH session.
func (m *Manager) Open(
	ctx context.Context,
	adminID int64,
	siteID string,
) (SessionInfo, error) {
	if ctx == nil {
		return SessionInfo{}, fmt.Errorf("context is required")
	}
	if adminID <= 0 {
		return SessionInfo{}, ErrInvalidAdminID
	}

	siteID = strings.TrimSpace(siteID)
	if siteID == "" {
		return SessionInfo{}, ErrInvalidSiteID
	}
	if err := ctx.Err(); err != nil {
		return SessionInfo{}, err
	}

	target, err := m.resolver.ResolveBySiteID(siteID)
	if err != nil {
		return SessionInfo{}, fmt.Errorf("resolve inventory target: %w", err)
	}

	id, err := newSessionID()
	if err != nil {
		return SessionInfo{}, err
	}

	now := time.Now()
	connectCtx, connectCancel := context.WithCancel(ctx)

	s := &Session{
		id:             id,
		adminID:        adminID,
		siteID:         target.Device.SiteID,
		deviceName:     target.Device.DeviceName,
		managementIP:   target.Device.ManagementIP,
		gatewayID:      target.Gateway.GatewayID,
		state:          StateConnecting,
		createdAt:      now,
		lastActivityAt: now,
		connectCancel:  connectCancel,
	}

	if err := m.reserve(s); err != nil {
		connectCancel()
		return SessionInfo{}, err
	}
	defer m.wg.Done()

	stopManagerCancellation := context.AfterFunc(m.ctx, connectCancel)
	client, connectErr := m.connector.Connect(connectCtx, target.Gateway)
	stopManagerCancellation()
	connectCancel()

	m.mu.Lock()

	current, exists := m.sessions[id]
	if m.closed || !exists || current != s {
		managerClosed := m.closed
		m.mu.Unlock()

		if client != nil {
			_ = client.Close()
		}
		if managerClosed {
			return SessionInfo{}, ErrManagerClosed
		}
		return SessionInfo{}, ErrSessionNotFound
	}

	// Respect caller cancellation before activating the session.
	if connectErr == nil {
		connectErr = ctx.Err()
	}

	if connectErr != nil || client == nil {
		m.removeLocked(s)
		m.mu.Unlock()

		if client != nil {
			_ = client.Close()
		}
		if connectErr != nil {
			return SessionInfo{}, fmt.Errorf("SSH connection failed: %w", connectErr)
		}
		return SessionInfo{}, fmt.Errorf("SSH connector returned nil client")
	}

	s.client = client
	s.connectCancel = nil
	s.state = StateActive
	s.lastActivityAt = time.Now()

	info := s.info()
	m.mu.Unlock()

	return info, nil
}

// Get returns a session only to its owning administrator.
func (m *Manager) Get(
	sessionID string,
	adminID int64,
) (SessionInfo, error) {
	if adminID <= 0 {
		return SessionInfo{}, ErrInvalidAdminID
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	s, exists := m.sessions[sessionID]
	if !exists {
		return SessionInfo{}, ErrSessionNotFound
	}
	if s.adminID != adminID {
		return SessionInfo{}, ErrSessionForbidden
	}

	return s.info(), nil
}

// List returns only sessions belonging to the requesting administrator.
func (m *Manager) List(adminID int64) ([]SessionInfo, error) {
	if adminID <= 0 {
		return nil, ErrInvalidAdminID
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	result := make([]SessionInfo, 0)
	for _, s := range m.sessions {
		if s.adminID == adminID {
			result = append(result, s.info())
		}
	}
	return result, nil
}

// Touch refreshes activity for an active session owned by the administrator.
func (m *Manager) Touch(sessionID string, adminID int64) error {
	if adminID <= 0 {
		return ErrInvalidAdminID
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	s, exists := m.sessions[sessionID]
	if !exists {
		return ErrSessionNotFound
	}
	if s.adminID != adminID {
		return ErrSessionForbidden
	}
	if s.state != StateActive {
		return ErrInvalidSessionState
	}

	s.lastActivityAt = time.Now()
	return nil
}

// CloseSession removes one session and releases its resources.
func (m *Manager) CloseSession(sessionID string, adminID int64) error {
	if adminID <= 0 {
		return ErrInvalidAdminID
	}

	m.mu.Lock()

	s, exists := m.sessions[sessionID]
	if !exists {
		m.mu.Unlock()
		return ErrSessionNotFound
	}
	if s.adminID != adminID {
		m.mu.Unlock()
		return ErrSessionForbidden
	}

	client, cancel := m.removeLocked(s)
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if client != nil {
		_ = client.Close()
	}
	return nil
}

// Close shuts down the manager and waits for in-flight connection attempts.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}

	m.mu.Lock()

	if m.closed {
		done := m.closeDone
		m.mu.Unlock()
		<-done
		return nil
	}

	m.closed = true
	m.cancel()

	var clients []SSHClient
	var cancellations []context.CancelFunc

	for _, s := range m.sessions {
		client, cancel := m.removeLocked(s)
		if client != nil {
			clients = append(clients, client)
		}
		if cancel != nil {
			cancellations = append(cancellations, cancel)
		}
	}

	m.mu.Unlock()

	for _, cancel := range cancellations {
		cancel()
	}
	for _, client := range clients {
		_ = client.Close()
	}

	// Open calls increment the wait group while holding m.mu.
	// Once closed is set, no further Open call can increment it.
	m.wg.Wait()
	close(m.closeDone)

	return nil
}

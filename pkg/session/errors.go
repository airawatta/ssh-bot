package session

import "errors"

var (
	ErrManagerClosed       = errors.New("session manager is closed")
	ErrSessionLimitGlobal  = errors.New("global session limit reached")
	ErrSessionLimitAdmin   = errors.New("administrator session limit reached")
	ErrDeviceSessionExists = errors.New("device already has an active or pending session")
	ErrSessionNotFound     = errors.New("session not found")
	ErrSessionForbidden    = errors.New("session access denied")
	ErrInvalidAdminID      = errors.New("administrator ID must be positive")
	ErrInvalidSiteID       = errors.New("site ID is required")
	ErrInvalidConnector    = errors.New("SSH connector is required")
	ErrInvalidResolver     = errors.New("inventory resolver is required")
	ErrInvalidSessionLimit = errors.New("session limits must be positive")
	ErrInvalidIdleTimeout  = errors.New("idle timeout must be positive")
	ErrInvalidSessionState = errors.New("invalid session state transition")
)

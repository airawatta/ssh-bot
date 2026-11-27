package app

import (
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Lifailon/ssh-bot/pkg/session"
)

type SessionManager interface {
	List(adminID int64) ([]session.SessionInfo, error)
	CloseSession(sessionID string, adminID int64) error
}

// HandleSessions lists sessions owned by the requesting administrator.
func HandleSessions(
	adminID int64,
	messageText string,
	manager SessionManager,
) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(messageText))
	if len(fields) == 0 {
		return "", false
	}

	command := strings.SplitN(fields[0], "@", 2)[0]
	if command != "/sessions" {
		return "", false
	}

	if len(fields) != 1 {
		return "Format perintah:\n/sessions", true
	}
	if adminID <= 0 || manager == nil {
		return "Session Manager tidak tersedia.", true
	}

	sessions, err := manager.List(adminID)
	if err != nil {
		log.Printf("[SESSIONS_LIST_FAILED] admin_id=%d error=%q", adminID, err.Error())
		return "Gagal mengambil daftar sesi.", true
	}

	if len(sessions) == 0 {
		return "Tidak ada sesi aktif milik Anda.", true
	}

	var response strings.Builder
	fmt.Fprintf(&response, "SESI MILIK ANDA: %d\n", len(sessions))

	for _, item := range sessions {
		fmt.Fprintf(
			&response,
			"\nSITE ID: %s\nPerangkat: %s\nGateway: %s\nStatus: %s\nSession ID: %s\n",
			item.SiteID,
			item.DeviceName,
			item.GatewayID,
			item.State,
			item.ID,
		)
	}

	return response.String(), true
}

// HandleDisconnect closes a session by SITE_ID, only for its owning administrator.
func HandleDisconnect(
	adminID int64,
	messageText string,
	manager SessionManager,
) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(messageText))
	if len(fields) == 0 {
		return "", false
	}

	command := strings.SplitN(fields[0], "@", 2)[0]
	if command != "/disconnect" {
		return "", false
	}

	if len(fields) != 2 {
		return "Format perintah:\n/disconnect SITE_ID", true
	}
	if adminID <= 0 || manager == nil {
		return "Session Manager tidak tersedia.", true
	}

	siteID := strings.TrimSpace(fields[1])
	if siteID == "" || strings.ContainsAny(siteID, "/\\|") {
		return "SITE_ID tidak valid.", true
	}

	sessions, err := manager.List(adminID)
	if err != nil {
		log.Printf(
			"[DISCONNECT_LIST_FAILED] admin_id=%d site_id=%q error=%q",
			adminID, siteID, err.Error(),
		)
		return "Gagal memeriksa sesi.", true
	}

	for _, item := range sessions {
		if !strings.EqualFold(item.SiteID, siteID) {
			continue
		}

		err = manager.CloseSession(item.ID, adminID)
		if err != nil {
			log.Printf(
				"[DISCONNECT_FAILED] admin_id=%d site_id=%q session_id=%q error=%q",
				adminID, item.SiteID, item.ID, err.Error(),
			)

			if errors.Is(err, session.ErrSessionForbidden) {
				return "Anda tidak memiliki izin untuk menutup sesi tersebut.", true
			}
			return "Sesi tidak dapat ditutup. Periksa kembali status sesi.", true
		}

		log.Printf(
			"[DISCONNECT_SUCCESS] admin_id=%d site_id=%q session_id=%q",
			adminID, item.SiteID, item.ID,
		)

		return fmt.Sprintf(
			"Sesi SSH gateway berhasil ditutup.\nSITE ID: %s\nSession ID: %s\nTerminal perangkat: BELUM TERSEDIA.",
			item.SiteID,
			item.ID,
		), true
	}

	return "Tidak ditemukan sesi milik Anda untuk SITE_ID tersebut.", true
}

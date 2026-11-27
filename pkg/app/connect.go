package app

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/Lifailon/ssh-bot/pkg/session"
)

type SessionOpener interface {
	Open(ctx context.Context, adminID int64, siteID string) (session.SessionInfo, error)
}

// HandleConnect processes /connect commands.
// The bool result indicates whether the message was a /connect command.
func HandleConnect(
	ctx context.Context,
	adminID int64,
	messageText string,
	opener SessionOpener,
) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(messageText))
	if len(fields) == 0 {
		return "", false
	}

	command := strings.SplitN(fields[0], "@", 2)[0]
	if command != "/connect" {
		return "", false
	}

	if len(fields) != 2 {
		return "Format perintah:\n/connect SITE_ID", true
	}

	if adminID <= 0 {
		return "Akses administrator tidak valid.", true
	}

	if ctx == nil {
		return "Permintaan tidak valid.", true
	}

	if opener == nil {
		return "Fitur koneksi perangkat belum tersedia.", true
	}

	siteID := strings.TrimSpace(fields[1])
	if siteID == "" || strings.ContainsAny(siteID, "/\\|") {
		return "SITE_ID tidak valid. Gunakan SITE_ID dari inventory.", true
	}

	info, err := opener.Open(ctx, adminID, siteID)
	if err != nil {
		// Local log only. The Telegram reply below stays generic.
		// %q escapes control characters and keeps the entry on one line.
		log.Printf(
			"[CONNECT_FAILED] admin_id=%d site_id=%q error=%q",
			adminID,
			siteID,
			err.Error(),
		)

		switch {
		case errors.Is(err, session.ErrSessionLimitGlobal):
			return "Batas maksimum sesi aktif bot telah tercapai.", true
		case errors.Is(err, session.ErrSessionLimitAdmin):
			return "Batas maksimum sesi administrator telah tercapai.", true
		case errors.Is(err, session.ErrDeviceSessionExists):
			return "Perangkat tersebut sudah memiliki sesi aktif atau sedang dibuka.", true
		case errors.Is(err, session.ErrManagerClosed):
			return "Session Manager sedang tidak tersedia.", true
		case errors.Is(err, session.ErrInvalidAdminID),
			errors.Is(err, session.ErrInvalidSiteID):
			return "Permintaan koneksi tidak valid.", true
		default:
			// Do not expose internal SSH, inventory, or credential errors.
			return "Gagal membuka sesi perangkat. Periksa SITE_ID, status perangkat, dan kesiapan gateway.", true
		}
	}

	return fmt.Sprintf(
		"Koneksi SSH gateway berhasil dibuka.\n\nSITE ID: %s\nPerangkat: %s\nManagement IP: %s\nGateway: %s\nStatus sesi gateway: %s\nSession ID: %s\nTerminal perangkat: BELUM TERSEDIA (PTY/Telnet belum diimplementasikan).",
		info.SiteID,
		info.DeviceName,
		info.ManagementIP,
		info.GatewayID,
		info.State,
		info.ID,
	), true
}

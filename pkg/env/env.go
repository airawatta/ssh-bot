package env

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Env struct {
	TELEGRAM_BOT_TOKEN   string
	TELEGRAM_USER_ID     int64
	TELEGRAM_ADMIN_IDS   []int64
	WIN_SHELL            string
	LINUX_SHELL          string
	PARALLEL_EXEC        bool
	SSH_PORT             string
	SSH_USER             string
	SSH_PASSWORD         string
	SSH_PRIVATE_KEY_PATH string
	SSH_CONNECT_TIMEOUT  string
	SSH_SAVE_ENV         bool
	SSH_HOSTS            string
	SSH_HOST_LIST        []string
	gatewayPasswords     map[string]string
	LOG_MODE             string

	MAX_ACTIVE_SESSIONS    int
	MAX_SESSIONS_PER_ADMIN int
	SESSION_IDLE_TIMEOUT   time.Duration
}

// GetEnv preserves the upstream API.
// New code and tests should use Load to receive configuration errors.
func (env *Env) GetEnv() {
	if err := env.Load(".env"); err != nil {
		log.Fatal(err)
	}
}

// Load reads and validates configuration from the supplied file.
func (env *Env) Load(path string) error {
	values, err := readConfig(path)
	if err != nil {
		return err
	}

	// Reset the receiver so repeated Load calls do not retain old values.
	*env = Env{}

	env.TELEGRAM_BOT_TOKEN = values["TELEGRAM_BOT_TOKEN"]

	// TELEGRAM_ADMIN_IDS takes precedence over the legacy single-admin setting.
	if raw := strings.TrimSpace(values["TELEGRAM_ADMIN_IDS"]); raw != "" {
		adminIDs, adminErr := parseAdminIDs(raw)
		if adminErr != nil {
			return adminErr
		}
		env.TELEGRAM_ADMIN_IDS = adminIDs
	} else if raw := strings.TrimSpace(values["TELEGRAM_USER_ID"]); raw != "" {
		id, parseErr := strconv.ParseInt(raw, 10, 64)
		if parseErr != nil || id <= 0 {
			return fmt.Errorf("TELEGRAM_USER_ID must be a positive integer")
		}
		env.TELEGRAM_ADMIN_IDS = []int64{id}
	}

	if len(env.TELEGRAM_ADMIN_IDS) > 0 {
		// Preserve compatibility with upstream code during migration.
		env.TELEGRAM_USER_ID = env.TELEGRAM_ADMIN_IDS[0]
	}
	env.WIN_SHELL = values["WIN_SHELL"]
	env.LINUX_SHELL = values["LINUX_SHELL"]
	env.SSH_PORT = values["SSH_PORT"]
	env.SSH_USER = values["SSH_USER"]
	env.SSH_PASSWORD = values["SSH_PASSWORD"]
	env.SSH_PRIVATE_KEY_PATH = values["SSH_PRIVATE_KEY_PATH"]
	env.SSH_CONNECT_TIMEOUT = values["SSH_CONNECT_TIMEOUT"]
	env.SSH_HOSTS = values["SSH_HOST_LIST"]
	env.gatewayPasswords = map[string]string{
		"GW01_AUTH": values["GW01_AUTH_PASSWORD"],
		"GW02_AUTH": values["GW02_AUTH_PASSWORD"],
	}
	env.LOG_MODE = strings.ToUpper(values["LOG_MODE"])

	var parseErr error

	if raw := values["PARALLEL_EXEC"]; raw != "" {
		env.PARALLEL_EXEC, parseErr = strconv.ParseBool(raw)
		if parseErr != nil {
			return fmt.Errorf("PARALLEL_EXEC must be true or false")
		}
	}

	if raw := values["SSH_SAVE_ENV"]; raw != "" {
		env.SSH_SAVE_ENV, parseErr = strconv.ParseBool(raw)
		if parseErr != nil {
			return fmt.Errorf("SSH_SAVE_ENV must be true or false")
		}
	}

	if env.TELEGRAM_BOT_TOKEN == "" {
		return fmt.Errorf("TELEGRAM_BOT_TOKEN is required")
	}
	if len(env.TELEGRAM_ADMIN_IDS) == 0 {
		return fmt.Errorf("at least one Telegram administrator is required")
	}

	// Defaults retained or defined for the adoption project.
	if env.WIN_SHELL == "" {
		env.WIN_SHELL = "powershell"
	}
	if env.LINUX_SHELL == "" {
		env.LINUX_SHELL = "sh"
	}
	if env.SSH_PORT == "" {
		env.SSH_PORT = "22"
	}
	if env.SSH_USER == "" {
		env.SSH_USER = "root"
	}
	if env.SSH_CONNECT_TIMEOUT == "" {
		env.SSH_CONNECT_TIMEOUT = "15"
	}
	if env.SSH_PRIVATE_KEY_PATH == "" {
		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			return fmt.Errorf("resolve user home directory: %w", homeErr)
		}
		env.SSH_PRIVATE_KEY_PATH = filepath.Join(home, ".ssh", "id_rsa")
	}

	port, err := strconv.Atoi(env.SSH_PORT)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("SSH_PORT must be an integer between 1 and 65535")
	}

	timeout, err := strconv.Atoi(env.SSH_CONNECT_TIMEOUT)
	if err != nil || timeout < 1 || timeout > 300 {
		return fmt.Errorf("SSH_CONNECT_TIMEOUT must be between 1 and 300 seconds")
	}

	env.MAX_ACTIVE_SESSIONS = 5
	env.MAX_SESSIONS_PER_ADMIN = 3
	env.SESSION_IDLE_TIMEOUT = 30 * time.Minute

	if raw := values["MAX_ACTIVE_SESSIONS"]; raw != "" {
		env.MAX_ACTIVE_SESSIONS, err = strconv.Atoi(raw)
		if err != nil || env.MAX_ACTIVE_SESSIONS < 1 || env.MAX_ACTIVE_SESSIONS > 100 {
			return fmt.Errorf("MAX_ACTIVE_SESSIONS must be between 1 and 100")
		}
	}

	if raw := values["MAX_SESSIONS_PER_ADMIN"]; raw != "" {
		env.MAX_SESSIONS_PER_ADMIN, err = strconv.Atoi(raw)
		if err != nil || env.MAX_SESSIONS_PER_ADMIN < 1 {
			return fmt.Errorf("MAX_SESSIONS_PER_ADMIN must be a positive integer")
		}
	}

	if env.MAX_SESSIONS_PER_ADMIN > env.MAX_ACTIVE_SESSIONS {
		return fmt.Errorf("MAX_SESSIONS_PER_ADMIN cannot exceed MAX_ACTIVE_SESSIONS")
	}

	if raw := values["SESSION_IDLE_TIMEOUT"]; raw != "" {
		env.SESSION_IDLE_TIMEOUT, err = time.ParseDuration(raw)
		if err != nil || env.SESSION_IDLE_TIMEOUT < time.Minute || env.SESSION_IDLE_TIMEOUT > 24*time.Hour {
			return fmt.Errorf("SESSION_IDLE_TIMEOUT must be between 1m and 24h")
		}
	}

	env.GetHost()

	if env.LOG_MODE == "DEBUG" {
		env.PrintEnv()
	}

	return nil
}

// readConfig splits each setting at the first '='.
// Values are not truncated at '#' because those characters may be part
// of tokens, passwords or other secrets. Full-line comments are supported.
func parseAdminIDs(raw string) ([]int64, error) {
	parts := strings.Split(raw, ",")
	ids := make([]int64, 0, len(parts))
	seen := make(map[int64]struct{}, len(parts))

	for _, part := range parts {
		value := strings.TrimSpace(part)
		if value == "" {
			return nil, fmt.Errorf("TELEGRAM_ADMIN_IDS contains an empty entry")
		}

		id, err := strconv.ParseInt(value, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("TELEGRAM_ADMIN_IDS must contain only positive integer IDs")
		}

		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("TELEGRAM_ADMIN_IDS contains duplicate ID %d", id)
		}

		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	return ids, nil
}

func readConfig(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config file: %w", err)
	}
	defer file.Close()

	values := make(map[string]string)
	scanner := bufio.NewScanner(file)
	lineNumber := 0

	for scanner.Scan() {
		lineNumber++
		line := strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\uFEFF")

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, found := strings.Cut(line, "=")
		if !found {
			return nil, fmt.Errorf("invalid config line %d: expected KEY=VALUE", lineNumber)
		}

		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)

		if key == "" {
			return nil, fmt.Errorf("invalid config line %d: empty key", lineNumber)
		}
		if _, exists := values[key]; exists {
			return nil, fmt.Errorf("duplicate config key %q at line %d", key, lineNumber)
		}

		// Strip matching outer quotes, but do not interpret characters
		// inside the value as comments or delimiters.
		if len(value) >= 2 {
			first := value[0]
			last := value[len(value)-1]
			if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
				value = value[1 : len(value)-1]
			}
		}

		values[key] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}

	return values, nil
}

func (env *Env) GetHost() {
	env.SSH_HOST_LIST = nil

	for _, host := range strings.Split(env.SSH_HOSTS, ",") {
		host = strings.TrimSpace(host)
		if host != "" {
			env.SSH_HOST_LIST = append(env.SSH_HOST_LIST, host)
		}
	}
}

// PrintEnv logs non-secret configuration metadata only.
func (env *Env) PrintEnv() {
	log.Println("[ENV] Configuration loaded")
	log.Printf("[ENV] TELEGRAM_BOT_TOKEN configured: %t\n", env.TELEGRAM_BOT_TOKEN != "")
	log.Printf("[ENV] TELEGRAM_ADMIN_IDS count: %d\n", len(env.TELEGRAM_ADMIN_IDS))
	log.Printf("[ENV] WIN_SHELL: %s\n", env.WIN_SHELL)
	log.Printf("[ENV] LINUX_SHELL: %s\n", env.LINUX_SHELL)
	log.Printf("[ENV] PARALLEL_EXEC: %t\n", env.PARALLEL_EXEC)
	log.Printf("[ENV] SSH_PORT: %s\n", env.SSH_PORT)
	log.Printf("[ENV] SSH_USER: %s\n", env.SSH_USER)
	log.Printf("[ENV] SSH_PASSWORD configured: %t\n", env.SSH_PASSWORD != "")
	log.Printf("[ENV] SSH_PRIVATE_KEY_PATH configured: %t\n", env.SSH_PRIVATE_KEY_PATH != "")
	log.Printf("[ENV] SSH_CONNECT_TIMEOUT: %s seconds\n", env.SSH_CONNECT_TIMEOUT)
	log.Printf("[ENV] SSH_SAVE_ENV: %t\n", env.SSH_SAVE_ENV)
	log.Printf("[ENV] SSH_HOST_LIST entries: %d\n", len(env.SSH_HOST_LIST))
	log.Printf("[ENV] MAX_ACTIVE_SESSIONS: %d\n", env.MAX_ACTIVE_SESSIONS)
	log.Printf("[ENV] MAX_SESSIONS_PER_ADMIN: %d\n", env.MAX_SESSIONS_PER_ADMIN)
	log.Printf("[ENV] SESSION_IDLE_TIMEOUT: %s\n", env.SESSION_IDLE_TIMEOUT)
}

// ResolveGatewayPassword returns the password for an explicitly approved
// gateway authentication reference. It never falls back to SSH_PASSWORD.
func (env *Env) ResolveGatewayPassword(authReference string) (string, error) {
	var variableName string

	switch authReference {
	case "GW01_AUTH":
		variableName = "GW01_AUTH_PASSWORD"
	case "GW02_AUTH":
		variableName = "GW02_AUTH_PASSWORD"
	default:
		return "", fmt.Errorf("unsupported gateway authentication reference")
	}

	password := env.gatewayPasswords[authReference]
	if strings.TrimSpace(password) == "" {
		return "", fmt.Errorf("gateway credential %s is missing or empty", variableName)
	}

	return password, nil
}

package inventory

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveKnownHostsPath accepts only a project-relative path.
// The final resolved target must remain inside projectRoot and be a regular file.
func ResolveKnownHostsPath(projectRoot, relativePath string) (string, error) {
	if strings.TrimSpace(projectRoot) == "" {
		return "", fmt.Errorf("project root is required")
	}

	if strings.TrimSpace(relativePath) == "" {
		return "", fmt.Errorf("known_hosts_file is required")
	}

	// Reject absolute paths, drive-relative paths, and UNC paths.
	if filepath.IsAbs(relativePath) || filepath.VolumeName(relativePath) != "" {
		return "", fmt.Errorf("known_hosts_file must be a relative path")
	}

	cleaned := filepath.Clean(relativePath)

	// IsLocal rejects paths that escape lexically, including parent traversal.
	if cleaned == "." || !filepath.IsLocal(cleaned) {
		return "", fmt.Errorf("known_hosts_file contains an unsafe path")
	}

	root, err := filepath.Abs(projectRoot)
	if err != nil {
		return "", fmt.Errorf("resolve project root: %w", err)
	}

	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolve project root symlinks: %w", err)
	}

	candidate, err := filepath.Abs(filepath.Join(root, cleaned))
	if err != nil {
		return "", fmt.Errorf("resolve known_hosts path: %w", err)
	}

	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve known_hosts symlinks: %w", err)
	}

	relative, err := filepath.Rel(root, candidate)
	if err != nil {
		return "", fmt.Errorf("check known_hosts path: %w", err)
	}

	if relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) ||
		filepath.IsAbs(relative) {
		return "", fmt.Errorf("known_hosts_file is outside project root")
	}

	info, err := os.Stat(candidate)
	if err != nil {
		return "", fmt.Errorf("stat known_hosts_file: %w", err)
	}

	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("known_hosts_file is not a regular file")
	}

	return candidate, nil
}

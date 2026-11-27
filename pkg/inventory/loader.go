package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// rejectDuplicateJSONKeys parses the complete JSON document and rejects
// duplicate object keys at every nesting level.
func rejectDuplicateJSONKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()

	first, err := decoder.Token()
	if err != nil {
		return fmt.Errorf("read JSON root: %w", err)
	}

	if err := scanJSONValue(decoder, first); err != nil {
		return err
	}

	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("JSON contains multiple top-level values")
		}
		return fmt.Errorf("invalid trailing JSON content: %w", err)
	}

	return nil
}

func scanJSONValue(decoder *json.Decoder, token json.Token) error {
	delimiter, isDelimiter := token.(json.Delim)
	if !isDelimiter {
		return nil
	}

	switch delimiter {
	case '{':
		seen := make(map[string]struct{})

		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return fmt.Errorf("read JSON object key: %w", err)
			}

			key, ok := keyToken.(string)
			if !ok {
				return fmt.Errorf("JSON object contains a non-string key")
			}

			if _, exists := seen[key]; exists {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}

			valueToken, err := decoder.Token()
			if err != nil {
				return fmt.Errorf("read JSON value for key %q: %w", key, err)
			}

			if err := scanJSONValue(decoder, valueToken); err != nil {
				return err
			}
		}

		closing, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("close JSON object: %w", err)
		}
		if closing != json.Delim('}') {
			return fmt.Errorf("invalid JSON object closing delimiter")
		}

	case '[':
		for decoder.More() {
			valueToken, err := decoder.Token()
			if err != nil {
				return fmt.Errorf("read JSON array value: %w", err)
			}

			if err := scanJSONValue(decoder, valueToken); err != nil {
				return err
			}
		}

		closing, err := decoder.Token()
		if err != nil {
			return fmt.Errorf("close JSON array: %w", err)
		}
		if closing != json.Delim(']') {
			return fmt.Errorf("invalid JSON array closing delimiter")
		}

	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
	}

	return nil
}

func Load(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read inventory: %w", err)
	}

	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("inventory JSON structure: %w", err)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var inv Inventory
	if err := decoder.Decode(&inv); err != nil {
		return nil, fmt.Errorf("decode inventory: %w", err)
	}

	if err := Validate(&inv); err != nil {
		return nil, fmt.Errorf("inventory validation: %w", err)
	}

	return &inv, nil
}

// LoadFromProject restricts the inventory file to the project directory.
// Both paths are resolved to detect traversal and symlink escapes.
func LoadFromProject(projectRoot, inventoryPath string) (*Inventory, error) {
	root, err := filepath.Abs(projectRoot)
	if err != nil {
		return nil, fmt.Errorf("resolve project root: %w", err)
	}

	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("resolve project root symlinks: %w", err)
	}

	candidate := inventoryPath
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}

	candidate, err = filepath.Abs(candidate)
	if err != nil {
		return nil, fmt.Errorf("resolve inventory path: %w", err)
	}

	candidate, err = filepath.EvalSymlinks(candidate)
	if err != nil {
		return nil, fmt.Errorf("resolve inventory symlinks: %w", err)
	}

	relative, err := filepath.Rel(root, candidate)
	if err != nil {
		return nil, fmt.Errorf("check inventory path: %w", err)
	}

	if relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) ||
		filepath.IsAbs(relative) {
		return nil, fmt.Errorf("inventory path is outside project root")
	}

	info, err := os.Stat(candidate)
	if err != nil {
		return nil, fmt.Errorf("stat inventory: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("inventory path is not a regular file")
	}

	return Load(candidate)
}

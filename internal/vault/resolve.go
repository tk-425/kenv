package vault

import (
	"fmt"
	"strings"
)

type UnknownPlaceholdersError struct {
	Unknown []string
}

func (e *UnknownPlaceholdersError) Error() string {
	return fmt.Sprintf("unknown placeholder(s): %s", strings.Join(e.Unknown, ", "))
}

type PlaceholderResolution struct {
	Values     map[string]string
	CrossScope bool
}

// ResolvePlaceholders resolves across the vault. An empty scopeID skips the scope comparison.
func ResolvePlaceholders(v Vault, placeholders []string, scopeID string) (PlaceholderResolution, error) {
	resolved := PlaceholderResolution{Values: make(map[string]string)}
	if len(placeholders) == 0 {
		return resolved, nil
	}

	byPlaceholder := make(map[string]Credential, len(v.Credentials))
	for _, credential := range v.Credentials {
		byPlaceholder[credential.Placeholder] = credential
	}

	unknown := make([]string, 0)
	seenUnknown := make(map[string]struct{})
	for _, placeholder := range placeholders {
		if credential, exists := byPlaceholder[placeholder]; exists {
			resolved.Values[placeholder] = credential.Secret
			resolved.CrossScope = resolved.CrossScope || (scopeID != "" && credential.ScopeID != scopeID)
			continue
		}

		if _, seen := seenUnknown[placeholder]; seen {
			continue
		}

		seenUnknown[placeholder] = struct{}{}
		unknown = append(unknown, placeholder)
	}

	if len(unknown) > 0 {
		return PlaceholderResolution{}, &UnknownPlaceholdersError{Unknown: unknown}
	}

	return resolved, nil
}

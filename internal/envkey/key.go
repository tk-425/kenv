// Package envkey defines the environment-key grammar shared by .env files and new credentials.
package envkey

// Valid reports whether key matches [A-Za-z_][A-Za-z0-9_]*.
func Valid(key string) bool {
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') {
			continue
		}
		if i == 0 || c < '0' || c > '9' {
			return false
		}
	}
	return key != ""
}

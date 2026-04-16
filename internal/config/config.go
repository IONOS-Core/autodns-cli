package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Config holds the AutoDNS API configuration.
type Config struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Context  int    `yaml:"context"`
	URL      string `yaml:"url"`
}

const DefaultURL = "https://api.autodns.com/v1"

// Load reads configuration from the config file and environment variables.
// Precedence: env vars > config file > defaults.
func Load() (*Config, error) {
	cfg := &Config{
		URL: DefaultURL,
	}

	// Try loading config file
	home, err := os.UserHomeDir()
	if err == nil {
		cfgPath := filepath.Join(home, ".autodns-cli.yaml")
		data, err := os.ReadFile(cfgPath)
		if err == nil {
			parseYAML(data, cfg)
		}
	}

	// Environment variables override config file
	if v := os.Getenv("AUTODNS_USER"); v != "" {
		cfg.Username = v
	}
	if v := os.Getenv("AUTODNS_PASSWORD"); v != "" {
		cfg.Password = v
	}
	if v := os.Getenv("AUTODNS_CONTEXT"); v != "" {
		ctx, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("AUTODNS_CONTEXT must be an integer: %w", err)
		}
		cfg.Context = ctx
	}
	if v := os.Getenv("AUTODNS_URL"); v != "" {
		cfg.URL = v
	}

	return cfg, nil
}

// Validate checks that required configuration fields are set.
func (c *Config) Validate() error {
	if c.Username == "" {
		return fmt.Errorf("username not configured (set AUTODNS_USER or username in ~/.autodns-cli.yaml)")
	}
	if c.Password == "" {
		return fmt.Errorf("password not configured (set AUTODNS_PASSWORD or password in ~/.autodns-cli.yaml)")
	}
	if c.Context == 0 {
		return fmt.Errorf("context not configured (set AUTODNS_CONTEXT or context in ~/.autodns-cli.yaml)")
	}
	return nil
}

// parseYAML is a minimal YAML parser for the simple key: value config file.
// Avoids pulling in a full YAML dependency for 4 fields.
func parseYAML(data []byte, cfg *Config) {
	lines := splitLines(data)
	for _, line := range lines {
		key, val := parseKV(line)
		switch key {
		case "username":
			cfg.Username = val
		case "password":
			cfg.Password = val
		case "context":
			if v, err := strconv.Atoi(val); err == nil {
				cfg.Context = v
			}
		case "url":
			if val != "" {
				cfg.URL = val
			}
		}
	}
}

func splitLines(data []byte) []string {
	var lines []string
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, string(data[start:i]))
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, string(data[start:]))
	}
	return lines
}

func parseKV(line string) (string, string) {
	for i, c := range line {
		if c == ':' {
			key := line[:i]
			val := line[i+1:]
			// Trim spaces and quotes
			val = trimSpace(val)
			if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
			return trimSpace(key), val
		}
	}
	return "", ""
}

func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

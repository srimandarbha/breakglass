package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
)

func TestParseSnowUTC(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    time.Time
		wantErr bool
	}{
		{
			name:  "standard ServiceNow UTC format",
			input: "2026-12-20 15:04:05",
			want:  time.Date(2026, 12, 20, 15, 4, 5, 0, time.UTC),
		},
		{
			name:  "with leading and trailing whitespace",
			input: "  2026-12-20 15:04:05  ",
			want:  time.Date(2026, 12, 20, 15, 4, 5, 0, time.UTC),
		},
		{
			name:  "RFC3339 Z",
			input: "2026-12-20T15:04:05Z",
			want:  time.Date(2026, 12, 20, 15, 4, 5, 0, time.UTC),
		},
		{
			name:  "RFC3339 with positive offset converted to UTC",
			input: "2026-12-20T20:34:05+05:30",
			want:  time.Date(2026, 12, 20, 15, 4, 5, 0, time.UTC),
		},
		{
			name:  "ISO-like without timezone treated as UTC",
			input: "2026-12-20T15:04:05",
			want:  time.Date(2026, 12, 20, 15, 4, 5, 0, time.UTC),
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: true,
		},
		{
			name:    "whitespace only",
			input:   "   \t\n ",
			wantErr: true,
		},
		{
			name:    "invalid format",
			input:   "12/20/2026 3:04 PM",
			wantErr: true,
		},
		{
			name:    "invalid calendar date",
			input:   "2026-02-30 10:00:00",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseSnowUTC(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseSnowUTC(%q) = %v, want error", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseSnowUTC(%q) unexpected error: %v", tc.input, err)
			}
			if !got.Equal(tc.want) {
				t.Fatalf("parseSnowUTC(%q) = %v, want %v", tc.input, got, tc.want)
			}
			if got.Location() != time.UTC {
				t.Fatalf("parseSnowUTC(%q) location = %v, want UTC", tc.input, got.Location())
			}
		})
	}
}

func TestCapTTLToWindow(t *testing.T) {
	t.Run("requested shorter than remaining window", func(t *testing.T) {
		end := time.Now().UTC().Add(30 * time.Minute)
		got, err := capTTLToWindow("10m", end)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "10m" {
			t.Fatalf("got %q, want %q", got, "10m")
		}
	})

	t.Run("requested longer than remaining window is capped", func(t *testing.T) {
		end := time.Now().UTC().Add(2*time.Minute + 500*time.Millisecond)
		got, err := capTTLToWindow("10m", end)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		d, err := time.ParseDuration(got)
		if err != nil {
			t.Fatalf("returned duration %q is invalid: %v", got, err)
		}
		if d < 118*time.Second || d > 121*time.Second {
			t.Fatalf("capped TTL = %s, expected ~2m0s", d)
		}
		if d.Truncate(time.Second) != d {
			t.Fatalf("capped TTL %s should be truncated to whole seconds", d)
		}
	})

	t.Run("sub-second remaining window returns error", func(t *testing.T) {
		end := time.Now().UTC().Add(300 * time.Millisecond)
		if got, err := capTTLToWindow("5m", end); err == nil {
			t.Fatalf("got %q, want error for sub-second remaining window", got)
		}
	})

	t.Run("window already expired returns error", func(t *testing.T) {
		end := time.Now().UTC().Add(-1 * time.Minute)
		if got, err := capTTLToWindow("5m", end); err == nil {
			t.Fatalf("got %q, want error for expired window", got)
		}
	})

	t.Run("invalid requested TTL returns error", func(t *testing.T) {
		end := time.Now().UTC().Add(30 * time.Minute)
		if got, err := capTTLToWindow("not-a-duration", end); err == nil {
			t.Fatalf("got %q, want error for invalid duration", got)
		}
	})
}

func TestLoadConfigFile(t *testing.T) {
	t.Run("parses comments blanks quotes and case-insensitive keys", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := filepath.Join(dir, "config")
		content := `
# Vault settings
; Semicolon comment
VAULT_ADDR = "https://vault.example.com:8200"
vault_namespace = 'admin/ocp'
vault_cacert = /etc/ssl/vault-ca.pem
`
		if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		vals, err := loadConfigFile(cfgPath)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if vals["vault_addr"] != "https://vault.example.com:8200" {
			t.Fatalf("vault_addr = %q", vals["vault_addr"])
		}
		if vals["vault_namespace"] != "admin/ocp" {
			t.Fatalf("vault_namespace = %q", vals["vault_namespace"])
		}
		if vals["vault_cacert"] != "/etc/ssl/vault-ca.pem" {
			t.Fatalf("vault_cacert = %q", vals["vault_cacert"])
		}
	})

	t.Run("missing default config file is ignored", func(t *testing.T) {
		t.Setenv("HOME", t.TempDir())
		vals, err := loadConfigFile("")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if vals != nil {
			t.Fatalf("expected nil map, got %v", vals)
		}
	})

	t.Run("missing explicit config file returns error", func(t *testing.T) {
		if _, err := loadConfigFile(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
			t.Fatal("expected error for missing explicit config file")
		}
	})

	t.Run("malformed line returns error", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "bad")
		if err := os.WriteFile(cfgPath, []byte("vault_addr_without_equals\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		if _, err := loadConfigFile(cfgPath); err == nil {
			t.Fatal("expected error for malformed line")
		}
	})
}

func TestApplyVaultConfigFromFile(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config")
	content := "vault_addr=https://vault-from-file.example.com:8200\nvault_namespace=ns-from-file\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("applies config file when env vars are unset", func(t *testing.T) {
		t.Setenv("VAULT_ADDR", "")
		t.Setenv("VAULT_NAMESPACE", "")
		t.Setenv("VAULT_CACERT", "")

		vcfg := vault.DefaultConfig()
		ns, err := applyVaultConfigFromFile(vcfg, cfgPath)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if vcfg.Address != "https://vault-from-file.example.com:8200" {
			t.Fatalf("Address = %q, want file value", vcfg.Address)
		}
		if ns != "ns-from-file" {
			t.Fatalf("namespace = %q, want %q", ns, "ns-from-file")
		}
	})

	t.Run("env vars take precedence over config file", func(t *testing.T) {
		t.Setenv("VAULT_ADDR", "https://vault-from-env.example.com:8200")
		t.Setenv("VAULT_NAMESPACE", "ns-from-env")
		t.Setenv("VAULT_CACERT", "")

		vcfg := vault.DefaultConfig()
		if err := vcfg.ReadEnvironment(); err != nil {
			t.Fatalf("ReadEnvironment: %v", err)
		}
		ns, err := applyVaultConfigFromFile(vcfg, cfgPath)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if vcfg.Address != "https://vault-from-env.example.com:8200" {
			t.Fatalf("Address = %q, want env value", vcfg.Address)
		}
		if ns != "" {
			t.Fatalf("namespace = %q, want empty when env is set", ns)
		}
	})
}

func TestReadTokenFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if got := readTokenFile(); got != "" {
		t.Fatalf("expected empty token when file absent, got %q", got)
	}

	tokPath := filepath.Join(home, ".vault-token")
	if err := os.WriteFile(tokPath, []byte("  hvs.test-token-123\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	if got := readTokenFile(); got != "hvs.test-token-123" {
		t.Fatalf("got %q, want %q", got, "hvs.test-token-123")
	}
}

func TestReorderFlags(t *testing.T) {
	var cfg config
	var showVersion bool
	fs := newFlagSet(&cfg, &showVersion)

	args := []string{
		"crc",
		"--config", "/home/user/.config/oc-vault-ssh/local.conf",
		"--ticket", "CHG0010001",
		"--ci=okd-sno-local",
		"--version",
	}
	reordered := reorderFlags(fs, args)
	if err := fs.Parse(reordered); err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if fs.Arg(0) != "crc" {
		t.Fatalf("positional arg = %q, want %q", fs.Arg(0), "crc")
	}
	if cfg.configFile != "/home/user/.config/oc-vault-ssh/local.conf" {
		t.Fatalf("configFile = %q", cfg.configFile)
	}
	if cfg.ticket != "CHG0010001" {
		t.Fatalf("ticket = %q", cfg.ticket)
	}
	if cfg.ci != "okd-sno-local" {
		t.Fatalf("ci = %q", cfg.ci)
	}
	if !showVersion {
		t.Fatal("expected showVersion to be true")
	}

	t.Run("stops reordering at double dash", func(t *testing.T) {
		var c config
		var sv bool
		fs2 := newFlagSet(&c, &sv)
		out := reorderFlags(fs2, []string{"crc", "--", "--ticket", "CHG0010001"})
		if err := fs2.Parse(out); err != nil {
			t.Fatalf("unexpected parse error: %v", err)
		}
		if c.ticket != "" {
			t.Fatalf("expected ticket after -- to stay positional, got %q", c.ticket)
		}
		if fs2.NArg() != 3 {
			t.Fatalf("expected 3 positional args, got %v", fs2.Args())
		}
	})
}

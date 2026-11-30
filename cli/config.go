package cli

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/logger"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage Argus configuration",
	Long:  `View, edit, or reset the Argus configuration file.`,
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show current configuration",
	Run:   runConfigShow,
}

var configEditCmd = &cobra.Command{
	Use:   "edit",
	Short: "Open configuration file in editor",
	Run:   runConfigEdit,
}

var configResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Reset configuration to defaults",
	Run:   runConfigReset,
}

var configPathCmd = &cobra.Command{
	Use:   "path",
	Short: "Show configuration file path",
	Run:   runConfigPath,
}

var configSetCmd = &cobra.Command{
	Use:   "set [key] [value]",
	Short: "Set a configuration value",
	Long: `Set a configuration value. Examples:
  argus config set api_keys.github ghp_xxxxx
  argus config set general.verbose true
  argus config set notifications.discord_webhook https://discord.com/api/webhooks/xxx`,
	Args: cobra.ExactArgs(2),
	Run:  runConfigSet,
}

func init() {
	configCmd.AddCommand(configShowCmd)
	configCmd.AddCommand(configEditCmd)
	configCmd.AddCommand(configResetCmd)
	configCmd.AddCommand(configPathCmd)
	configCmd.AddCommand(configSetCmd)
	rootCmd.AddCommand(configCmd)
}

func runConfigShow(cmd *cobra.Command, args []string) {
	cfgPath := resolveConfigPath()

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			logger.Warning("No configuration file found. Creating default...")
			_, err = config.LoadOrCreate(cfgPath)
			if err != nil {
				logger.Error("Failed to create config: %v", err)
				return
			}
			data, _ = os.ReadFile(cfgPath)
		} else {
			logger.Error("Failed to read config: %v", err)
			return
		}
	}

	fmt.Println(string(data))
}

func runConfigEdit(cmd *cobra.Command, args []string) {
	cfgPath := resolveConfigPath()

	// Ensure config exists
	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		logger.Info("Creating default configuration...")
		if _, err := config.LoadOrCreate(cfgPath); err != nil {
			logger.Error("Failed to create config: %v", err)
			return
		}
	}

	// Determine editor
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = os.Getenv("VISUAL")
	}
	if editor == "" {
		switch runtime.GOOS {
		case "windows":
			editor = "notepad"
		case "darwin":
			editor = "nano"
		default:
			editor = "vim"
		}
	}

	logger.Info("Opening config in %s...", editor)

	bin, edArgs := buildEditorArgs(editor, cfgPath)
	c := exec.Command(bin, edArgs...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr

	if err := c.Run(); err != nil {
		logger.Error("Failed to open editor: %v", err)
		logger.Info("Config file location: %s", cfgPath)
	}
}

// buildEditorArgs splits editor invocations containing flags (e.g. "code --wait")
// while preserving an exact filesystem binary path if one exists as-is.
func buildEditorArgs(editor, cfgPath string) (string, []string) {
	if _, err := os.Stat(editor); err == nil {
		return editor, []string{cfgPath}
	}
	parts := strings.Fields(editor)
	if len(parts) == 0 {
		return editor, []string{cfgPath}
	}
	return parts[0], append(parts[1:], cfgPath)
}

func runConfigReset(cmd *cobra.Command, args []string) {
	cfgPath := resolveConfigPath()

	logger.Warning("This will reset your configuration to defaults.")
	logger.Warning("Your current config will be backed up.")

	// Backup existing config
	if _, err := os.Stat(cfgPath); err == nil {
		backupPath := cfgPath + ".backup"
		if err := os.Rename(cfgPath, backupPath); err != nil {
			logger.Error("Failed to backup config: %v", err)
			return
		}
		logger.Info("Backed up to: %s", backupPath)
	}

	// Create new default config
	cfg := config.DefaultConfig()
	if err := config.Save(cfg, cfgPath); err != nil {
		logger.Error("Failed to create config: %v", err)
		return
	}

	logger.Success("Configuration reset to defaults!")
	logger.Info("Config file: %s", cfgPath)
}

func runConfigPath(cmd *cobra.Command, args []string) {
	fmt.Println(resolveConfigPath())
}

// ─────────────────────────────────────────────────────────────
// Config key registry (F17)
//
// Each entry maps a dot-separated key to a setter function.
// Adding a new key requires only adding one line here — the help
// text and validation are auto-generated from the map keys.
// ─────────────────────────────────────────────────────────────

type configSetter func(cfg *config.Config, value string) error

func setBoolField(target *bool) configSetter {
	return func(_ *config.Config, v string) error {
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("expected boolean (true/false), got %q", v)
		}
		*target = b
		return nil
	}
}

func setNonNegIntField(target *int) configSetter {
	return func(_ *config.Config, v string) error {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n < 0 {
			return fmt.Errorf("expected non-negative integer, got %q", v)
		}
		*target = n
		return nil
	}
}

var configKeys = map[string]configSetter{
	// API keys
	"api_keys.github":         func(c *config.Config, v string) error { c.APIKeys.GitHub = v; return nil },
	"api_keys.shodan":         func(c *config.Config, v string) error { c.APIKeys.Shodan = v; return nil },
	"api_keys.censys":         func(c *config.Config, v string) error { c.APIKeys.Censys = v; return nil },
	"api_keys.censys_id":      func(c *config.Config, v string) error { c.APIKeys.CensysID = v; return nil },
	"api_keys.censys_secret":  func(c *config.Config, v string) error { c.APIKeys.CensysSecret = v; return nil },
	"api_keys.fofa":           func(c *config.Config, v string) error { c.APIKeys.Fofa = v; return nil },
	"api_keys.fofa_email":     func(c *config.Config, v string) error { c.APIKeys.FofaEmail = v; return nil },
	"api_keys.quake":          func(c *config.Config, v string) error { c.APIKeys.Quake = v; return nil },
	"api_keys.quake_email":    func(c *config.Config, v string) error { c.APIKeys.QuakeEmail = v; return nil },
	"api_keys.zoomeye":        func(c *config.Config, v string) error { c.APIKeys.ZoomEye = v; return nil },
	"api_keys.zoomeye_email":  func(c *config.Config, v string) error { c.APIKeys.ZoomEyeEmail = v; return nil },
	"api_keys.securitytrails": func(c *config.Config, v string) error { c.APIKeys.SecurityTrails = v; return nil },
	"api_keys.virustotal":     func(c *config.Config, v string) error { c.APIKeys.VirusTotal = v; return nil },
	"api_keys.chaos":          func(c *config.Config, v string) error { c.APIKeys.Chaos = v; return nil },

	// General
	"general.verbose": func(c *config.Config, v string) error { return setBoolField(&c.General.Verbose)(c, v) },
	"general.mode": func(c *config.Config, v string) error {
		if v != "native" && v != "docker" {
			return fmt.Errorf("expected 'native' or 'docker', got %q", v)
		}
		c.General.Mode = v
		return nil
	},
	"general.output_dir":      func(c *config.Config, v string) error { c.General.OutputDir = v; return nil },
	"general.database_path":   func(c *config.Config, v string) error { c.General.DatabasePath = v; return nil },
	"general.proxy":           func(c *config.Config, v string) error { c.General.Proxy = v; return nil },
	"general.user_agent":      func(c *config.Config, v string) error { c.General.UserAgent = v; return nil },
	"general.ua_rotation":     func(c *config.Config, v string) error { return setBoolField(&c.General.UARotation)(c, v) },
	"general.resolvers_file":  func(c *config.Config, v string) error { c.General.ResolversFile = v; return nil },
	"general.max_retries":     func(c *config.Config, v string) error { return setNonNegIntField(&c.General.MaxRetries)(c, v) },
	"general.retry_delay_sec": func(c *config.Config, v string) error { return setNonNegIntField(&c.General.RetryDelaySec)(c, v) },

	// Rate limits
	"rate_limits.global_rps": func(c *config.Config, v string) error { return setNonNegIntField(&c.RateLimits.GlobalRPS)(c, v) },

	// Notifications
	"notifications.discord_webhook": func(c *config.Config, v string) error {
		c.Notifications.DiscordWebhook = v
		if v != "" {
			c.Notifications.Enabled = true
		}
		return nil
	},
	"notifications.slack_webhook": func(c *config.Config, v string) error {
		c.Notifications.SlackWebhook = v
		if v != "" {
			c.Notifications.Enabled = true
		}
		return nil
	},
	"notifications.webhook_url": func(c *config.Config, v string) error {
		c.Notifications.WebhookURL = v
		if v != "" {
			c.Notifications.Enabled = true
		}
		return nil
	},
	"notifications.telegram_bot_token": func(c *config.Config, v string) error {
		c.Notifications.TelegramBotToken = v
		if v != "" && c.Notifications.TelegramChatID != "" {
			c.Notifications.Enabled = true
		}
		return nil
	},
	"notifications.telegram_chat_id": func(c *config.Config, v string) error {
		c.Notifications.TelegramChatID = v
		if v != "" && c.Notifications.TelegramBotToken != "" {
			c.Notifications.Enabled = true
		}
		return nil
	},
	"notifications.enabled":       func(c *config.Config, v string) error { return setBoolField(&c.Notifications.Enabled)(c, v) },
	"notifications.step_complete": func(c *config.Config, v string) error { return setBoolField(&c.Notifications.StepComplete)(c, v) },
	"notifications.min_severity": func(c *config.Config, v string) error {
		norm := strings.ToLower(strings.TrimSpace(v))
		switch norm {
		case "info", "low", "medium", "high", "critical":
			c.Notifications.MinSeverity = norm
			return nil
		default:
			return fmt.Errorf("notifications.min_severity must be one of info, low, medium, high, critical (got %q)", v)
		}
	},
}

func runConfigSet(cmd *cobra.Command, args []string) {
	key := args[0]
	value := args[1]

	cfgPath := resolveConfigPath()

	// Load or create config
	cfg, err := config.LoadOrCreate(cfgPath)
	if err != nil {
		logger.Error("Failed to load config: %v", err)
		return
	}

	// Look up setter in registry
	setter, ok := configKeys[key]
	if !ok {
		logger.Error("Unknown config key: %s", key)
		logger.Info("Available keys:")

		// Group and sort keys by prefix for pretty deterministic display
		groups := map[string][]string{}
		var prefixes []string
		for k := range configKeys {
			prefix := strings.SplitN(k, ".", 2)[0]
			if _, exists := groups[prefix]; !exists {
				prefixes = append(prefixes, prefix)
			}
			groups[prefix] = append(groups[prefix], k)
		}
		sort.Strings(prefixes)
		for _, prefix := range prefixes {
			logger.Info("  [%s]", prefix)
			keys := groups[prefix]
			sort.Strings(keys)
			for _, k := range keys {
				logger.Info("    %s", k)
			}
		}
		return
	}

	if err := setter(cfg, value); err != nil {
		logger.Error("Invalid value for %s: %v", key, err)
		return
	}

	// Save config
	if err := config.Save(cfg, cfgPath); err != nil {
		logger.Error("Failed to save config: %v", err)
		return
	}

	logger.Success("Set %s = %s", key, maskSecret(key, value))
	if key == "notifications.telegram_bot_token" && cfg.Notifications.TelegramChatID == "" {
		logger.Info("Also set notifications.telegram_chat_id to auto-enable Telegram notifications.")
	} else if key == "notifications.telegram_chat_id" && cfg.Notifications.TelegramBotToken == "" {
		logger.Info("Also set notifications.telegram_bot_token to auto-enable Telegram notifications.")
	}
}

func maskSecret(key, value string) string {
	// Mask sensitive values
	if len(value) > 8 && (strings.Contains(key, "token") || strings.Contains(key, "key") || strings.Contains(key, "secret") || strings.Contains(key, "webhook")) {
		return value[:4] + "****" + value[len(value)-4:]
	}
	return value
}

package config

import (
	"os"
	"time"
)

// Config holds runtime configuration for the PatchGuard control-plane server.
type Config struct {
	Port                   string
	DatabaseURL            string
	AdminToken             string
	CORSOrigin             string
	FeedSyncInterval       time.Duration
	MigrationsDir          string
	BootstrapEnrollToken   string
	AppSecretKey           string
	BootstrapAdminUser     string
	BootstrapAdminPassword string
	BootstrapAdminEmail    string
	NVDAPIKey              string
	AuthDisabled           bool
}

// Load reads configuration from environment variables with safe MVP defaults.
func Load() Config {
	syncInterval := 6 * time.Hour
	if raw := os.Getenv("FEED_SYNC_INTERVAL"); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			syncInterval = d
		}
	}

	return Config{
		Port:                   getEnv("PORT", "8080"),
		DatabaseURL:            getEnv("DATABASE_URL", "postgres://patchguard:patchguard@localhost:5432/patchguard?sslmode=disable"),
		AdminToken:             os.Getenv("ADMIN_TOKEN"),
		CORSOrigin:             getEnv("CORS_ORIGIN", "*"),
		FeedSyncInterval:       syncInterval,
		MigrationsDir:          getEnv("MIGRATIONS_DIR", "migrations"),
		BootstrapEnrollToken:   os.Getenv("BOOTSTRAP_ENROLL_TOKEN"),
		AppSecretKey:           os.Getenv("APP_SECRET_KEY"),
		BootstrapAdminUser:     os.Getenv("BOOTSTRAP_ADMIN_USER"),
		BootstrapAdminPassword: os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"),
		BootstrapAdminEmail:    getEnv("BOOTSTRAP_ADMIN_EMAIL", "admin@patchguard.local"),
		NVDAPIKey:              os.Getenv("NVD_API_KEY"),
		AuthDisabled:           os.Getenv("AUTH_DISABLED") == "true" || os.Getenv("AUTH_DISABLED") == "1",
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

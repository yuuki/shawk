package shawkconnector

import (
	"testing"
	"time"
)

func TestConfigValidate(t *testing.T) {
	ok := createDefaultConfig()
	ok.Postgres.DSNFile = "/etc/shawk/postgres-dsn"
	ok.PeerCIDRs = map[string]string{"office-lan": "192.168.10.0/24"}
	ok.PeerHosts = true
	ok.Networks = map[string]string{"mgmt": "10.0.0.0/16", "ib": "10.10.0.0/16, fd00:10::/32"}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid config: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"no dsn":            func(c *Config) { c.Postgres.DSNFile = "" },
		"both dsn":          func(c *Config) { c.Postgres.DSN = "postgres://x" },
		"no write interval": func(c *Config) { c.WriteInterval = 0 },
		"short ttl":         func(c *Config) { c.IdleTTL = time.Second },
		"no peers":          func(c *Config) { c.MaxPeers = 0 },
		"no services":       func(c *Config) { c.MaxServices = 0 },
		"bad cidr":          func(c *Config) { c.PeerCIDRs = map[string]string{"x": "10.0.0.0/33"} },
		"reserved name":     func(c *Config) { c.PeerCIDRs = map[string]string{"~other": "10.0.0.0/8"} },
		"short retention":   func(c *Config) { c.Retention = time.Hour },
		"no hosts":          func(c *Config) { c.MaxHosts = 0 },
		"no series":         func(c *Config) { c.MaxSeriesPerHost = 0 },
		"no pending rows":   func(c *Config) { c.MaxPendingRows = 0 },
		"no peer hosts":     func(c *Config) { c.MaxPeerHosts = 0 },
		"empty service":     func(c *Config) { c.PeerHostServices = []string{""} },
		"networks without peer hosts": func(c *Config) {
			c.PeerHosts = false
			c.Networks = map[string]string{"ib": "10.10.0.0/16"}
		},
		"bad network":           func(c *Config) { c.Networks = map[string]string{"ib": "10.10.0.0/40"} },
		"reserved network name": func(c *Config) { c.Networks = map[string]string{"~unknown": "10.10.0.0/16"} },
		"network named twice":   func(c *Config) { c.Networks = map[string]string{"ib": "10.10.0.0/16", "ipoib": "10.10.0.0/16"} },
		// Names written to PostgreSQL, whose text takes neither NUL nor
		// bytes that are not UTF-8 (#254).
		"NUL in a name":         func(c *Config) { c.PeerCIDRs = map[string]string{"lan\x00": "10.0.0.0/8"} },
		"name not UTF-8":        func(c *Config) { c.PeerCIDRs = map[string]string{"lan\xff": "10.0.0.0/8"} },
		"NUL in a service":      func(c *Config) { c.PortAgnosticServices = []string{"srun\x00"} },
		"NUL in a dynamic name": func(c *Config) { c.DynamicPorts = map[string]DynamicPortsConfig{"mpi\x00": {Ports: "60001-63000"}} },
		"NUL in a translation": func(c *Config) {
			c.Translations = map[string]TranslationConfig{"vip\x00": {Virtual: []string{"10.0.100.1:80"}, Backends: []string{"10.0.1.10"}}}
		},
	} {
		c := *ok
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestConfigValidateJobRetention: job_retention is zero (as retention), or
// at least 24h and not longer than a retention that is not zero (zero
// keeps rows forever).
func TestConfigValidateJobRetention(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		retention, jobs time.Duration
		ok              bool
	}{
		{400 * day, 0, true},
		{400 * day, day, true},
		{400 * day, 14 * day, true},
		{400 * day, 400 * day, true},
		{0, 14 * day, true},
		{400 * day, -day, false},
		{0, -day, false},
		{400 * day, time.Hour, false},
		{0, time.Hour, false},
		{400 * day, 401 * day, false},
	} {
		cfg := createDefaultConfig()
		cfg.Postgres.DSN = "postgres://x"
		cfg.Retention = tc.retention
		cfg.JobRetention = tc.jobs
		if err := cfg.Validate(); (err == nil) != tc.ok {
			t.Errorf("retention %s, job_retention %s: %v", tc.retention, tc.jobs, err)
		}
	}
}

// TestConfigValidateBounds: a prefix under two names in peer_cidrs and an
// idle_ttl shorter than 2m are refused.
func TestConfigValidateBounds(t *testing.T) {
	cfg := createDefaultConfig()
	cfg.Postgres.DSN = "postgres://x"
	cfg.PeerCIDRs = map[string]string{"lan": "10.0.0.0/8", "office": "10.0.0.0/8"}
	if err := cfg.Validate(); err == nil {
		t.Error("the same prefix under two names was accepted")
	}
	cfg.PeerCIDRs = nil
	cfg.WriteInterval = time.Second
	cfg.IdleTTL = 30 * time.Second
	if err := cfg.Validate(); err == nil {
		t.Error("an idle_ttl shorter than 2m was accepted")
	}
}

func TestWriteIntervalBound(t *testing.T) {
	cfg := createDefaultConfig()
	cfg.Postgres.DSN = "postgres://x"
	cfg.WriteInterval = 2 * time.Minute
	if err := cfg.Validate(); err == nil {
		t.Error("a write_interval beyond the alive window of agents was accepted")
	}
}

func TestConfigValidateSQLite(t *testing.T) {
	ok := createDefaultConfig()
	ok.SQLite.Path = "/var/lib/shawk-collector/shawk.db"
	ok.SQLite.BusyTimeout = 5 * time.Second
	ok.PeerCIDRs = map[string]string{"office-lan": "192.168.10.0/24"}
	ok.PeerHosts = true
	ok.Networks = map[string]string{"mgmt": "10.0.0.0/16"}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid sqlite config: %v", err)
	}
	mem := *ok
	mem.SQLite.Path = ":memory:"
	if err := mem.Validate(); err != nil {
		t.Errorf(":memory: sqlite config: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"both postgres dsn and sqlite":      func(c *Config) { c.Postgres.DSN = "postgres://x" },
		"both postgres dsn_file and sqlite": func(c *Config) { c.Postgres.DSNFile = "/etc/shawk/postgres-dsn" },
		"postgres migrate with sqlite":      func(c *Config) { c.Postgres.Migrate = true },
		"negative busy_timeout":             func(c *Config) { c.SQLite.BusyTimeout = -time.Second },
		"negative retention":                func(c *Config) { c.Retention = -time.Hour },
		"blank sqlite path":                 func(c *Config) { c.SQLite.Path = "   " },
		"nul in sqlite path":                func(c *Config) { c.SQLite.Path = "/tmp/a\x00b.db" },
		"file uri sqlite path":              func(c *Config) { c.SQLite.Path = "file:/tmp/shawk.db" },
		"query uri sqlite path":             func(c *Config) { c.SQLite.Path = "/tmp/shawk.db?mode=ro" },
		"fragment uri sqlite path":          func(c *Config) { c.SQLite.Path = "/tmp/shawk.db#frag" },
		"job_users with sqlite":             func(c *Config) { c.JobUsers = true },
		"node_states_file with sqlite":      func(c *Config) { c.NodeStatesFile = "/etc/shawk/node-states.json" },
		"maintenance_file with sqlite":      func(c *Config) { c.MaintenanceFile = "/etc/shawk/maintenance.yaml" },
		"job_retention with sqlite":         func(c *Config) { c.JobRetention = 14 * 24 * time.Hour },
	} {
		c := *ok
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

package shawkconnector

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Config configures the shawk connector.
type Config struct {
	Postgres PostgresConfig `mapstructure:"postgres"`
	// SQLite configures an embedded SQLite store instead of PostgreSQL, for
	// single-connector lightweight deployments where Grafana reads
	// Prometheus only (docs/design.md).
	SQLite SQLiteConfig `mapstructure:"sqlite"`
	// WriteInterval is how often the changes of every host are written to
	// the store and the names of peers are reloaded from it.
	WriteInterval time.Duration `mapstructure:"write_interval"`
	// IdleTTL is how long an output series is sent after its input stopped.
	IdleTTL time.Duration `mapstructure:"idle_ttl"`
	// MaxPeers bounds the values of service.peer.name per host, local
	// service and role; the others are folded into ~other.
	MaxPeers int `mapstructure:"max_peers"`
	// MaxServices bounds the local services per host, whose service.name
	// and service.namespace make the job of the outputs; the others are
	// folded into ~other. PostgreSQL keeps them all.
	MaxServices int `mapstructure:"max_services"`
	// PeerCIDRs names address ranges of peers that are not resolved to a
	// service, e.g. office-lan: 192.168.10.0/24. A value may list several
	// prefixes separated by commas. The narrowest matching range wins.
	PeerCIDRs map[string]string `mapstructure:"peer_cidrs"`
	// InventoryFile is a file in YAML or JSON that lists the hosts expected
	// in the fleet, with all their addresses, roles and node names in
	// Slurm (inventory.go). The connector reads it every write interval and
	// writes it to the store; while it cannot be read or is invalid, the
	// contents last read stay. Unset, the connector leaves the inventory in
	// the store as it is.
	InventoryFile string `mapstructure:"inventory_file"`
	// KeepPeerAddress keeps network.peer.address in the output. It raises
	// the number of series with the number of peer addresses.
	KeepPeerAddress bool `mapstructure:"keep_peer_address"`
	// PeerHosts adds the family of outputs per peer host (shawk_host_*),
	// which carry shawk.peer.host besides the attributes of the other
	// outputs. The other outputs do not change.
	PeerHosts bool `mapstructure:"peer_hosts"`
	// MaxPeerHosts bounds the values of shawk.peer.host per host, local
	// service, role and peer service; the others are folded into ~other.
	MaxPeerHosts int `mapstructure:"max_peer_hosts"`
	// PeerHostServices, if set, restricts the family per peer host to the
	// dependencies with one of these services ([namespace/]name, as
	// service.peer.name names them: slurm-job for the processes of Slurm
	// jobs) at either end, so that both sides of a dependency have it or
	// neither.
	PeerHostServices []string `mapstructure:"peer_host_services"`
	// Networks names the address ranges of the networks of the fleet, e.g.
	// ib: 10.10.0.0/16 and mgmt: 10.0.0.0/16, to tell which network a
	// connection used. A value may list several prefixes separated by
	// commas, and the narrowest matching range wins. The outputs per peer
	// host then carry the network of the local address of their edges
	// (shawk.local.network) and that of the peer address
	// (shawk.peer.network); other addresses are ~unknown if not routed on
	// the Internet and ~external otherwise. Those of Unix sockets, which
	// have no address, carry no network. It needs peer_hosts, and the other
	// outputs do not change.
	Networks map[string]string `mapstructure:"networks"`
	// Retention is how long rows are kept in PostgreSQL after they were
	// last seen; zero keeps them forever. The connector deletes older rows
	// every hour. With sqlite, each internal cache table keeps its own
	// fixed window (up to 30 days).
	Retention time.Duration `mapstructure:"retention"`
	// JobRetention, if shorter than Retention, is how long the rows of the
	// processes of Slurm jobs (units slurm/...) are kept in PostgreSQL
	// after they were last seen: their edges, Unix edges and listeners,
	// then the processes no row refers to. Jobs listen on a port chosen
	// anew at every run, so their rows grow with the runs rather than with
	// the dependencies. The dependencies between services
	// (known_dependencies) and the rows of other processes, those that
	// connect to jobs included, keep Retention. Zero (the default) is
	// Retention. Not supported with sqlite, whose tables keep their own
	// fixed windows.
	JobRetention time.Duration `mapstructure:"job_retention"`
	// Translations are relays without an agent that rewrite the addresses of
	// connections (load balancers, virtual addresses, TCP proxies), by name.
	// The client edges to their virtual addresses are matched with the
	// server edges of their backends, in PostgreSQL and in the names of
	// peers.
	Translations map[string]TranslationConfig `mapstructure:"translations"`
	// PortAgnosticServices are services that listen on a port chosen anew
	// at every run, such as srun and salloc without SrunPortRange, by their
	// service name in PostgreSQL and Prometheus (slurm-job for the
	// processes of Slurm jobs). Dependencies on them are
	// aggregated without their port: server.port is 0 in the outputs, and
	// the dependencies between services of PostgreSQL, with what appeared
	// and disappeared, have port 0. The edges keep their port.
	PortAgnosticServices []string `mapstructure:"port_agnostic_services"`
	// DynamicPorts are ranges of ports by name, such as the SrunPortRange of
	// a Slurm cluster, on which dependencies are aggregated without their
	// port as on port_agnostic_services.
	DynamicPorts map[string]DynamicPortsConfig `mapstructure:"dynamic_ports"`
	// JobUsers keeps the users of the processes of Slurm jobs in
	// PostgreSQL: the user id an agent run with -job-users sends
	// (process.user.id) becomes part of the identity of such a process,
	// so that its rows grow with users. User ids with executables, peers
	// and times tell the activity of the jobs of other users, so the view
	// that shows them (shawk_v1.job_edges) is for administrators; grants.sql
	// keeps it from Grafana.
	JobUsers bool `mapstructure:"job_users"`
	// HostIdentity tells whom the connector believes about the host of a
	// request. "certificate" accepts the metrics of a host only over gRPC
	// from an agent whose verified client certificate names the host.name
	// it sends (as a DNS name, or as the common name of a certificate
	// without DNS names), so that an agent cannot write as another host;
	// the receiver must require client certificates. It then holds at most
	// 4 hosts of a certificate, whatever their host.id. "none" (the
	// default) believes the host.name and host.id of every request.
	HostIdentity string `mapstructure:"host_identity"`
	// MaxHosts bounds the hosts the connector holds: those that sent within
	// idle_ttl. The requests of further hosts are refused until hosts
	// expire; the hosts held are never evicted.
	MaxHosts int `mapstructure:"max_hosts"`
	// MaxSeriesPerHost bounds the edges, listeners, translations and
	// addresses the connector holds per host, from their first request
	// until idle_ttl after their latest. Further ones are dropped until
	// some expire, and the host is not observed meanwhile.
	MaxSeriesPerHost int `mapstructure:"max_series_per_host"`
	// MaxPendingRows bounds the rows kept for the store while they cannot
	// be written. Beyond it, the changes of the hosts pending the longest
	// are dropped, and the hosts are not observed over them.
	MaxPendingRows int `mapstructure:"max_pending_rows"`
	// NodeStatesFile is a file, in YAML or JSON, with the states of nodes
	// that a cron job reads from Slurm every minute. The connector reads it
	// every write interval and writes the states to PostgreSQL with their
	// times, where they tell why hosts were not observed and which stopped
	// agents are planned.
	NodeStatesFile string `mapstructure:"node_states_file"`
	// MaintenanceFile is a file, in YAML or JSON, with the maintenance
	// windows registered for hosts, read like NodeStatesFile.
	MaintenanceFile string `mapstructure:"maintenance_file"`
}

// PostgresConfig configures the connection to PostgreSQL.
type PostgresConfig struct {
	// DSN is a connection string, e.g. postgres://shawk@db/shawk.
	DSN string `mapstructure:"dsn"`
	// DSNFile is a file that holds the connection string, so that the
	// password stays out of the configuration.
	DSNFile string `mapstructure:"dsn_file"`
	// Migrate applies the bundled migrations at start. The role then needs
	// to own the schemas shawk and shawk_v1.
	Migrate bool `mapstructure:"migrate"`
}

// SQLiteConfig configures the embedded SQLite store of the connector
// (single-connector lightweight mode, without PostgreSQL).
type SQLiteConfig struct {
	// Path is the path to the SQLite database file, or ":memory:" for
	// in-memory operation.
	Path string `mapstructure:"path"`
	// BusyTimeout is how long SQLite waits on a busy lock before failing
	// (default 5s).
	BusyTimeout time.Duration `mapstructure:"busy_timeout"`
}

func (c *Config) useSQLite() bool { return c.SQLite.Path != "" }

// jobRetention returns the retention of the rows of Slurm jobs when it is
// shorter than retention (zero keeps rows forever), and zero when they are
// pruned with the others.
func (c *Config) jobRetention() time.Duration {
	if c.useSQLite() || c.JobRetention <= 0 || (c.Retention > 0 && c.JobRetention >= c.Retention) {
		return 0
	}
	return c.JobRetention
}

func validateSQLitePath(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("sqlite.path must not be blank")
	}
	if strings.ContainsRune(path, 0) {
		return errors.New("sqlite.path must not contain NUL")
	}
	if path == ":memory:" {
		return nil
	}
	if strings.HasPrefix(path, "file:") || strings.ContainsAny(path, "?#") {
		return errors.New("sqlite.path must be a plain file path or :memory:, not a URI")
	}
	return nil
}

// maxWriteInterval is the longest write interval.
const maxWriteInterval = time.Minute

// The defaults of max_hosts, max_series_per_host and max_pending_rows are
// far above what one connector serves (it takes the requests of its hosts
// one at a time), what a large host sends (the flow table of an agent holds
// 16384 flows per interval by default), and the rows of such a fleet.
const (
	defaultMaxHosts         = 10000
	defaultMaxSeriesPerHost = 100000
	defaultMaxPendingRows   = 10000000
)

func createDefaultConfig() *Config {
	return &Config{
		WriteInterval:    time.Minute,
		IdleTTL:          15 * time.Minute,
		MaxPeers:         50,
		MaxServices:      200,
		MaxPeerHosts:     500,
		Retention:        3 * 365 * 24 * time.Hour,
		MaxHosts:         defaultMaxHosts,
		MaxSeriesPerHost: defaultMaxSeriesPerHost,
		MaxPendingRows:   defaultMaxPendingRows,
	}
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	errs := c.validateStore()
	errs = append(errs, c.validateTimes()...)
	errs = append(errs, c.validateLimits()...)
	errs = append(errs, c.validateNames()...)
	return errors.Join(errs...)
}

// validateStore checks the choice of the store, and the keys that only
// PostgreSQL supports.
func (c *Config) validateStore() []error {
	var errs []error
	hasPG := c.Postgres.DSN != "" || c.Postgres.DSNFile != ""
	hasSQLite := c.useSQLite()
	switch {
	case hasPG && hasSQLite:
		errs = append(errs, errors.New("set only one of postgres and sqlite"))
	case !hasPG && !hasSQLite:
		errs = append(errs, errors.New("postgres: set exactly one of dsn and dsn_file, or set sqlite.path"))
	case hasPG && (c.Postgres.DSN == "") == (c.Postgres.DSNFile == ""):
		errs = append(errs, errors.New("postgres: set exactly one of dsn and dsn_file"))
	}
	if hasSQLite {
		if err := validateSQLitePath(c.SQLite.Path); err != nil {
			errs = append(errs, err)
		}
		if c.SQLite.BusyTimeout < 0 {
			errs = append(errs, errors.New("sqlite.busy_timeout must not be negative"))
		}
		if c.Postgres.Migrate {
			errs = append(errs, errors.New("postgres.migrate cannot be set with sqlite"))
		}
		if c.JobUsers {
			errs = append(errs, errors.New("job_users is not supported with sqlite"))
		}
		if c.NodeStatesFile != "" {
			errs = append(errs, errors.New("node_states_file is not supported with sqlite"))
		}
		if c.MaintenanceFile != "" {
			errs = append(errs, errors.New("maintenance_file is not supported with sqlite"))
		}
		if c.JobRetention != 0 {
			errs = append(errs, errors.New("job_retention is not supported with sqlite"))
		}
	}
	return errs
}

// validateTimes checks the intervals and the retentions.
func (c *Config) validateTimes() []error {
	var errs []error
	if c.WriteInterval <= 0 || c.WriteInterval > maxWriteInterval {
		// Connectors learn the agents of the hosts they do not receive from
		// PostgreSQL, which must be fresh within the alive window.
		errs = append(errs, fmt.Errorf("write_interval must be positive and at most %s", maxWriteInterval))
	}
	if c.IdleTTL < c.WriteInterval || c.IdleTTL < 2*time.Minute {
		// Inputs must outlive a few intervals of the agents (15s) and delays.
		errs = append(errs, errors.New("idle_ttl must be at least 2m and not shorter than write_interval"))
	}
	if c.Retention < 0 {
		errs = append(errs, errors.New("retention must not be negative"))
	} else if !c.useSQLite() && c.Retention != 0 && c.Retention < 24*time.Hour {
		errs = append(errs, errors.New("retention must be zero (keep forever) or at least 24h"))
	}
	switch {
	case c.JobRetention < 0:
		errs = append(errs, errors.New("job_retention must not be negative"))
	case c.JobRetention != 0 && c.JobRetention < 24*time.Hour:
		errs = append(errs, errors.New("job_retention must be zero (as retention) or at least 24h"))
	case c.JobRetention != 0 && c.Retention > 0 && c.JobRetention > c.Retention:
		errs = append(errs, errors.New("job_retention must not be longer than retention"))
	}
	return errs
}

// validateLimits checks the bounds of what the connector holds and writes.
func (c *Config) validateLimits() []error {
	var errs []error
	if c.MaxPeers < 1 {
		errs = append(errs, errors.New("max_peers must be at least 1"))
	}
	if c.MaxServices < 1 {
		errs = append(errs, errors.New("max_services must be at least 1"))
	}
	if c.MaxPeerHosts < 1 {
		errs = append(errs, errors.New("max_peer_hosts must be at least 1"))
	}
	for _, s := range c.PeerHostServices {
		if s == "" {
			errs = append(errs, errors.New("peer_host_services: empty service"))
		}
	}
	if c.MaxHosts < 1 {
		errs = append(errs, errors.New("max_hosts must be at least 1"))
	}
	if c.MaxSeriesPerHost < 1 {
		errs = append(errs, errors.New("max_series_per_host must be at least 1"))
	}
	if c.MaxPendingRows < 1 {
		errs = append(errs, errors.New("max_pending_rows must be at least 1"))
	}
	return errs
}

// validateNames checks the keys that name peers, services and hosts.
func (c *Config) validateNames() []error {
	var errs []error
	if _, err := parsePeerCIDRs(c.PeerCIDRs); err != nil {
		errs = append(errs, err)
	}
	if _, err := parseNetworks(c.Networks); err != nil {
		errs = append(errs, err)
	}
	if len(c.Networks) > 0 && !c.PeerHosts {
		// Only the outputs per peer host carry the networks.
		errs = append(errs, errors.New("networks needs peer_hosts"))
	}
	if _, err := parseTranslations(c.Translations); err != nil {
		errs = append(errs, err)
	}
	if _, err := parsePortRules(c.PortAgnosticServices, c.DynamicPorts); err != nil {
		errs = append(errs, err)
	}
	switch c.HostIdentity {
	case "", hostIdentityNone, hostIdentityCertificate:
	default:
		errs = append(errs, fmt.Errorf("host_identity must be %s or %s", hostIdentityNone, hostIdentityCertificate))
	}
	return errs
}

// parsePeerCIDRs parses peer_cidrs, narrowest prefixes first.
func parsePeerCIDRs(m map[string]string) ([]namedPrefix, error) {
	return parseRanges("peer_cidrs", m)
}

// parseNetworks parses networks, narrowest prefixes first.
func parseNetworks(m map[string]string) ([]namedPrefix, error) {
	return parseRanges("networks", m)
}

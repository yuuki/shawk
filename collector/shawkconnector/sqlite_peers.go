package shawkconnector

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/netip"
	"time"
)

// sqliteQueryRows runs a query and calls scan for each of its rows, as
// queryRows does for PostgreSQL.
func sqliteQueryRows(ctx context.Context, db *sql.DB, query string, scan func(*sql.Rows) error, args ...any) error {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// sqliteAddr parses an address as the tables store it; the readers skip the
// rows whose address does not parse.
func sqliteAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func sqliteTime(ns int64) time.Time { return time.Unix(0, ns).UTC() }

// sqlitePeerCutoffs are the times, in nanoseconds, that bound what one read
// of the peers takes from the hosts and their addresses.
type sqlitePeerCutoffs struct {
	// recent: the hosts seen since then give the endpoints and the agents.
	recent int64
	// alive: an agent and its address must have been seen since then.
	alive int64
	// former: the addresses seen since then give the former holders, when
	// withFormer is set.
	former     int64
	withFormer bool
	// host is the earlier of recent and former: the rows read.
	host int64
}

func newSQLitePeerCutoffs(now time.Time, formerWindow time.Duration) sqlitePeerCutoffs {
	c := sqlitePeerCutoffs{
		recent: now.Add(-30 * 24 * time.Hour).UnixNano(),
		alive:  now.Add(-aliveWindow).UnixNano(),
	}
	c.host = c.recent
	if formerWindow > 0 {
		c.withFormer = true
		c.former = now.Add(-formerWindow).UnixNano()
		c.host = min(c.host, c.former)
	}
	return c
}

type sqliteHostInfo struct {
	hostname      string
	lastSeen      int64
	lastHeartbeat int64
	udpTraced     bool
	peerFold      string
	peerInternal  []netip.Prefix
}

// sqlitePeerHosts are the hosts of one read of the peers: all of those read,
// and of them the ones seen recently.
type sqlitePeerHosts struct {
	all    map[string]sqliteHostInfo
	recent map[string]sqliteHostInfo
}

type sqliteHostAddrKey struct {
	hostID string
	addr   netip.Addr
}

type sqliteAddrPeriod struct {
	first, last int64
}

type sqliteAddrRow struct {
	sqliteHostAddrKey
	sqliteAddrPeriod
}

// sqlitePeerAddrs is one scan of host_addrs, from which the current
// addresses, the moved addresses, the addresses of agents and the former
// holders are computed with the same semantics as PostgreSQL.
type sqlitePeerAddrs struct {
	rows []sqliteAddrRow
	// hostMaxLast is the latest report of any address by a recent host.
	hostMaxLast map[string]int64
	// mine is the latest report of an address by a recent host.
	mine map[sqliteHostAddrKey]int64
	// newest is the latest start of a period of an address on any host.
	newest map[netip.Addr]int64
	// former is the latest period of an address on a host, of the periods
	// that count for the former holders.
	former map[sqliteHostAddrKey]sqliteAddrPeriod
}

func (s *sqliteStore) peers(ctx context.Context, learnedTTL, formerWindow time.Duration) (peerRows, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out peerRows
	now := s.now()
	cut := newSQLitePeerCutoffs(now, formerWindow)

	hosts, err := s.queryPeerHosts(ctx, cut)
	if err != nil {
		return out, err
	}
	addrs, err := s.queryPeerAddrs(ctx, cut, hosts)
	if err != nil {
		return out, err
	}
	out.agents = addrs.agents(hosts, cut)
	if cut.withFormer {
		out.former = addrs.formerHolders(hosts)
	}

	if out.endpoints, err = s.queryServiceEndpoints(ctx, cut.recent, addrs.current(hosts), addrs.moved()); err != nil {
		return out, err
	}
	if out.clients, err = s.queryClientEndpoints(ctx, now.Add(-time.Hour).UnixNano()); err != nil {
		return out, err
	}
	if out.unix, err = s.queryUnixEndpoints(ctx, cut.recent); err != nil {
		return out, err
	}
	if out.learned, err = s.queryLearnedTranslations(ctx, now.Add(-learnedTTL).UnixNano()); err != nil {
		return out, err
	}
	return out, nil
}

func (s *sqliteStore) queryPeerHosts(ctx context.Context, cut sqlitePeerCutoffs) (sqlitePeerHosts, error) {
	hosts := sqlitePeerHosts{all: map[string]sqliteHostInfo{}, recent: map[string]sqliteHostInfo{}}
	err := sqliteQueryRows(ctx, s.db, `
SELECT id, hostname, last_seen, last_heartbeat, udp_traced, peer_fold, peer_internal
FROM hosts
WHERE last_seen > ?`,
		func(rows *sql.Rows) error {
			var id string
			var hi sqliteHostInfo
			var udp int
			var internal sql.NullString
			if err := rows.Scan(&id, &hi.hostname, &hi.lastSeen, &hi.lastHeartbeat, &udp, &hi.peerFold, &internal); err != nil {
				return err
			}
			hi.udpTraced = udp != 0
			if internal.Valid {
				var ps []string
				if err := json.Unmarshal([]byte(internal.String), &ps); err == nil {
					hi.peerInternal = parsePrefixes(ps)
				}
			}
			hosts.all[id] = hi
			if hi.lastSeen > cut.recent {
				hosts.recent[id] = hi
			}
			return nil
		}, cut.host)
	return hosts, err
}

func (s *sqliteStore) queryPeerAddrs(ctx context.Context, cut sqlitePeerCutoffs, hosts sqlitePeerHosts) (*sqlitePeerAddrs, error) {
	pa := &sqlitePeerAddrs{
		hostMaxLast: map[string]int64{},
		mine:        map[sqliteHostAddrKey]int64{},
		newest:      map[netip.Addr]int64{},
		former:      map[sqliteHostAddrKey]sqliteAddrPeriod{},
	}
	err := sqliteQueryRows(ctx, s.db, `
SELECT host_id, addr, first_seen, last_seen
FROM host_addrs
WHERE last_seen > ?`,
		func(rows *sql.Rows) error {
			var r sqliteAddrRow
			var addrStr string
			if err := rows.Scan(&r.hostID, &addrStr, &r.first, &r.last); err != nil {
				return err
			}
			var ok bool
			if r.addr, ok = sqliteAddr(addrStr); ok {
				pa.add(r, cut, hosts)
			}
			return nil
		}, cut.host)
	return pa, err
}

func (pa *sqlitePeerAddrs) add(r sqliteAddrRow, cut sqlitePeerCutoffs, hosts sqlitePeerHosts) {
	pa.rows = append(pa.rows, r)
	pa.newest[r.addr] = max(pa.newest[r.addr], r.first)
	k := r.sqliteHostAddrKey
	if _, ok := hosts.recent[r.hostID]; ok {
		pa.hostMaxLast[r.hostID] = max(pa.hostMaxLast[r.hostID], r.last)
		// Not max: a key is added only for a report after the epoch, as
		// moved walks the keys.
		if r.last > pa.mine[k] {
			pa.mine[k] = r.last
		}
	}
	if cut.withFormer && r.last > cut.former && !r.addr.IsLoopback() {
		cur, ok := pa.former[k]
		if !ok || r.last > cur.last || (r.last == cur.last && r.first > cur.first) {
			pa.former[k] = r.sqliteAddrPeriod
		}
	}
}

// moved returns the addresses that another host started to hold well after
// the latest report of a recent host: its endpoints no longer name them.
func (pa *sqlitePeerAddrs) moved() map[sqliteHostAddrKey]bool {
	moved := map[sqliteHostAddrKey]bool{}
	for k, myLast := range pa.mine {
		if !k.addr.IsLoopback() && pa.newest[k.addr] > myLast+int64(aliveWindow) {
			moved[k] = true
		}
	}
	return moved
}

// current returns the addresses each recent host held at its latest report.
func (pa *sqlitePeerAddrs) current(hosts sqlitePeerHosts) map[string]map[netip.Addr]bool {
	current := map[string]map[netip.Addr]bool{}
	for _, r := range pa.rows {
		if _, ok := hosts.recent[r.hostID]; !ok {
			continue
		}
		if r.last < pa.hostMaxLast[r.hostID]-int64(aliveWindow) {
			continue
		}
		m := current[r.hostID]
		if m == nil {
			m = map[netip.Addr]bool{}
			current[r.hostID] = m
		}
		m[r.addr] = true
	}
	return current
}

// agents returns the addresses of the agents that are alive.
func (pa *sqlitePeerAddrs) agents(hosts sqlitePeerHosts, cut sqlitePeerCutoffs) []agentAddrRow {
	alive := map[sqliteHostAddrKey]int64{}
	for _, r := range pa.rows {
		hi, ok := hosts.recent[r.hostID]
		if ok && hi.lastHeartbeat > cut.alive && r.last > cut.alive {
			alive[r.sqliteHostAddrKey] = max(alive[r.sqliteHostAddrKey], r.last)
		}
	}
	var out []agentAddrRow
	for k, seen := range alive {
		hi := hosts.recent[k.hostID]
		out = append(out, agentAddrRow{
			addr: k.addr,
			host: k.hostID,
			seen: sqliteTime(seen),
			agent: agentHost{
				seen:      sqliteTime(hi.lastHeartbeat),
				udpTraced: hi.udpTraced,
				name:      hi.hostname,
				fold:      hi.peerFold,
				internal:  hi.peerInternal,
			},
		})
	}
	return out
}

// formerHolders returns, for each address, the host that reported it last,
// unless another host held it within shareWindow of the start of that
// period: such an address is shared and has no one holder.
func (pa *sqlitePeerAddrs) formerHolders(hosts sqlitePeerHosts) []formerHolderRow {
	type candidate struct {
		hostID string
		sqliteAddrPeriod
	}
	byAddr := map[netip.Addr][]candidate{}
	for k, p := range pa.former {
		byAddr[k.addr] = append(byAddr[k.addr], candidate{hostID: k.hostID, sqliteAddrPeriod: p})
	}
	var out []formerHolderRow
	for a, cs := range byAddr {
		best := cs[0]
		for _, c := range cs[1:] {
			if c.last > best.last || (c.last == best.last && c.hostID < best.hostID) {
				best = c
			}
		}
		shared := false
		for _, o := range cs {
			if o.hostID != best.hostID && o.last > best.first+int64(shareWindow) {
				shared = true
				break
			}
		}
		hi, ok := hosts.all[best.hostID]
		if shared || !ok {
			continue
		}
		out = append(out, formerHolderRow{
			addr: a,
			formerHolder: formerHolder{
				host:     best.hostID,
				name:     hi.hostname,
				lastSeen: sqliteTime(best.last),
			},
		})
	}
	return out
}

// sqliteEndpointMerge merges the rows of the listeners and of the endpoints
// that served flows into one endpoint per address, port, host and service.
type sqliteEndpointMerge struct {
	moved  map[sqliteHostAddrKey]bool
	merged map[sqliteEndpointGroup]*sqliteEndpointSeen
}

type sqliteEndpointGroup struct {
	addr    netip.Addr
	port    uint16
	proto   string
	hostID  string
	service string
}

type sqliteEndpointSeen struct {
	lastSeen int64
	exact    bool
	slurmJob bool
}

func (m *sqliteEndpointMerge) add(k sqliteEndpointGroup, seen sqliteEndpointSeen) {
	if m.moved[sqliteHostAddrKey{hostID: k.hostID, addr: k.addr}] {
		return
	}
	v := m.merged[k]
	if v == nil {
		m.merged[k] = &seen
		return
	}
	v.lastSeen = max(v.lastSeen, seen.lastSeen)
	v.exact = v.exact || seen.exact
	v.slurmJob = v.slurmJob || seen.slurmJob
}

// scanSQLiteEndpoint scans a row of host, protocol, address, port, service,
// Slurm job and last seen; ok is false for an address that does not parse.
func scanSQLiteEndpoint(rows *sql.Rows) (k sqliteEndpointGroup, seen sqliteEndpointSeen, ok bool, err error) {
	var addrStr string
	var port, job int
	if err = rows.Scan(&k.hostID, &k.proto, &addrStr, &port, &k.service, &job, &seen.lastSeen); err != nil {
		return k, seen, false, err
	}
	k.port, seen.slurmJob = uint16(port), job != 0
	k.addr, ok = sqliteAddr(addrStr)
	return k, seen, ok, nil
}

func (s *sqliteStore) queryServiceEndpoints(
	ctx context.Context,
	recentCutoff int64,
	currentAddrs map[string]map[netip.Addr]bool,
	moved map[sqliteHostAddrKey]bool,
) ([]endpointRow, error) {
	m := sqliteEndpointMerge{moved: moved, merged: map[sqliteEndpointGroup]*sqliteEndpointSeen{}}

	// The listeners: one bound to an address is an exact endpoint, one bound
	// to a wildcard is an endpoint of every current address of its family.
	err := sqliteQueryRows(ctx, s.db, `
WITH recent_hosts AS (SELECT id FROM hosts WHERE last_seen > ?),
listened AS (
  SELECT l.host_id, max(l.last_seen) AS max_last
  FROM listeners l
  JOIN recent_hosts h ON h.id = l.host_id
  GROUP BY l.host_id
)
SELECT l.host_id, l.proto, l.addr, l.port, l.service_name, l.slurm_job, l.last_seen
FROM listened li
JOIN listeners l ON l.host_id = li.host_id AND l.last_seen >= li.max_last - ?
WHERE l.service_name IS NOT NULL`,
		func(rows *sql.Rows) error {
			k, seen, ok, err := scanSQLiteEndpoint(rows)
			if err != nil {
				return err
			}
			if !ok {
				return nil
			}
			if !k.addr.IsUnspecified() {
				seen.exact = true
				m.add(k, seen)
				return nil
			}
			wildcard := k.addr
			for ca := range currentAddrs[k.hostID] {
				if wildcard.Is6() || ca.Is4() {
					k.addr = ca
					m.add(k, seen)
				}
			}
			return nil
		}, recentCutoff, int64(time.Hour))
	if err != nil {
		return nil, err
	}

	// The endpoints that served flows.
	err = sqliteQueryRows(ctx, s.db, `
WITH recent_hosts AS (SELECT id FROM hosts WHERE last_seen > ?),
reported AS (
  SELECT host_id, max(max_last) AS max_last
  FROM (
    SELECT l.host_id, max(l.last_seen) AS max_last
    FROM listeners l
    JOIN recent_hosts h ON h.id = l.host_id
    GROUP BY l.host_id
    UNION ALL
    SELECT se.host_id, max(se.last_seen) AS max_last
    FROM server_endpoints se
    JOIN recent_hosts h ON h.id = se.host_id
    GROUP BY se.host_id
  )
  GROUP BY host_id
)
SELECT se.host_id, se.proto, se.local_addr, se.port, se.service_name, se.slurm_job, se.last_seen
FROM reported r
JOIN server_endpoints se ON se.host_id = r.host_id AND se.last_seen >= r.max_last - ?`,
		func(rows *sql.Rows) error {
			k, seen, ok, err := scanSQLiteEndpoint(rows)
			if err != nil {
				return err
			}
			if !ok {
				return nil
			}
			seen.exact = true
			m.add(k, seen)
			return nil
		}, recentCutoff, int64(7*24*time.Hour))
	if err != nil {
		return nil, err
	}

	out := make([]endpointRow, 0, len(m.merged))
	for k, v := range m.merged {
		out = append(out, endpointRow{
			key: endpointKey{addr: k.addr, port: k.port, proto: k.proto},
			endpoint: endpoint{
				host:     k.hostID,
				service:  sqlitePeerService(k.service, v.slurmJob),
				exact:    v.exact,
				lastSeen: sqliteTime(v.lastSeen),
			},
		})
	}
	return out, nil
}

// sqlitePeerService names the processes of Slurm jobs as Prometheus names
// them, as the endpoints of PostgreSQL do (pgStore.serviceEndpoints).
func sqlitePeerService(service string, slurmJob bool) string {
	if slurmJob {
		return slurmJobService
	}
	return service
}

func (s *sqliteStore) queryClientEndpoints(ctx context.Context, cutoff int64) ([]clientRow, error) {
	var out []clientRow
	err := sqliteQueryRows(ctx, s.db, `
SELECT client_addr, server_addr, port, proto, host_id, service_name, slurm_job, last_seen
FROM client_endpoints
WHERE last_seen > ?`,
		func(rows *sql.Rows) error {
			var clientStr, serverStr, proto, hostID, svc string
			var port, job int
			var last int64
			if err := rows.Scan(&clientStr, &serverStr, &port, &proto, &hostID, &svc, &job, &last); err != nil {
				return err
			}
			ca, ok1 := sqliteAddr(clientStr)
			sa, ok2 := sqliteAddr(serverStr)
			if !ok1 || !ok2 {
				return nil
			}
			out = append(out, clientRow{
				key: clientKey{client: ca, server: sa, port: uint16(port), proto: proto},
				endpoint: endpoint{
					host:     hostID,
					service:  sqlitePeerService(svc, job != 0),
					exact:    true,
					lastSeen: sqliteTime(last),
				},
			})
			return nil
		}, cutoff)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *sqliteStore) queryUnixEndpoints(ctx context.Context, recentCutoff int64) ([]unixEndpointRow, error) {
	type groupKey struct {
		hostID  string
		path    string
		netns   uint64
		service string
	}
	type groupVal struct {
		lastSeen int64
		slurmJob bool
	}
	merged := map[groupKey]*groupVal{}
	err := sqliteQueryRows(ctx, s.db, `
WITH recent_hosts AS (SELECT id FROM hosts WHERE last_seen > ?),
latest AS (
  SELECT u.host_id, max(u.last_seen) AS max_last
  FROM unix_listeners u
  JOIN recent_hosts h ON h.id = u.host_id
  GROUP BY u.host_id
)
SELECT u.host_id, u.path, u.netns, u.service_name, u.slurm_job, u.last_seen
FROM latest la
JOIN unix_listeners u ON u.host_id = la.host_id AND u.last_seen >= la.max_last - ?`,
		func(rows *sql.Rows) error {
			var k groupKey
			var netns, lastSeen int64
			var job int
			if err := rows.Scan(&k.hostID, &k.path, &netns, &k.service, &job, &lastSeen); err != nil {
				return err
			}
			k.netns = uint64(netns)
			v := merged[k]
			if v == nil {
				merged[k] = &groupVal{lastSeen: lastSeen, slurmJob: job != 0}
				return nil
			}
			v.lastSeen = max(v.lastSeen, lastSeen)
			v.slurmJob = v.slurmJob || job != 0
			return nil
		}, recentCutoff, int64(time.Hour))
	if err != nil {
		return nil, err
	}

	out := make([]unixEndpointRow, 0, len(merged))
	for k, v := range merged {
		out = append(out, unixEndpointRow{
			key:          unixKey{host: k.hostID, path: k.path},
			unixEndpoint: unixEndpoint{netns: k.netns, service: sqlitePeerService(k.service, v.slurmJob)},
			lastSeen:     sqliteTime(v.lastSeen),
		})
	}
	return out, nil
}

func (s *sqliteStore) queryLearnedTranslations(ctx context.Context, cutoff int64) ([]learnedRow, error) {
	var out []learnedRow
	err := sqliteQueryRows(ctx, s.db, `
SELECT host_id, proto, netns, client_addr, virtual_addr, virtual_port,
       source_addr, backend_addr, backend_port, last_seen
FROM learned_translations
WHERE last_seen > ?`,
		func(rows *sql.Rows) error {
			var r learnedRow
			var netns, last int64
			var addrs [4]string
			var vport, bport int
			if err := rows.Scan(&r.host, &r.id.proto, &netns, &addrs[0], &addrs[1], &vport, &addrs[2], &addrs[3], &bport, &last); err != nil {
				return err
			}
			for i, dst := range []*netip.Addr{&r.id.client, &r.id.virtual, &r.id.source, &r.id.backend} {
				var ok bool
				if *dst, ok = sqliteAddr(addrs[i]); !ok {
					return nil
				}
			}
			r.id.netns, r.id.vport, r.id.bport = uint64(netns), uint16(vport), uint16(bport)
			r.lastSeen = sqliteTime(last)
			out = append(out, r)
			return nil
		}, cutoff)
	if err != nil {
		return nil, err
	}
	return out, nil
}

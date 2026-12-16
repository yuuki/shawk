package shawkconnector

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/collector/connector/connectortest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

func TestHostKey(t *testing.T) {
	// The host id of shawk before the connector existed: the first 8 bytes
	// of SHA-256 of the machine id, a newline and the host name.
	if got := hostKey("4c4c4544003910528036b4c04f4d3732", "app-01"); got != "c101ee9541aca28b" {
		t.Errorf("hostKey = %s", got)
	}
	if hostKey("a", "h1") == hostKey("a", "h2") {
		t.Error("cloned hosts with the same machine id collide")
	}
}

// TestGoldenRequest decodes a request written by the agent's tests.
func TestGoldenRequest(t *testing.T) {
	b, err := os.ReadFile("testdata/agent-request.json")
	if err != nil {
		t.Fatal(err)
	}
	md, err := (&pmetric.JSONUnmarshaler{}).UnmarshalMetrics(b)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := parseResource(md.ResourceMetrics().At(0))
	if err != nil {
		t.Fatal(err)
	}
	if hb.invalid != 0 {
		t.Errorf("%d invalid data points", hb.invalid)
	}
	if hb.key != hostKey("4c4c4544003910528036b4c04f4d3732", "app-01") || hb.hostname != "app-01" ||
		hb.kernel != "5.14.0-503.el9.x86_64" || hb.agentVersion != "v0.9.0" || len(hb.addrs) != 2 {
		t.Errorf("host = %+v", hb)
	}
	if !hb.segmentStart.Equal(t0.Add(-time.Hour)) || !hb.udpTraced || hb.dropped != 7 || hb.netnsScope != "all" {
		t.Errorf("agent status = %v %v %v %q", hb.segmentStart, hb.udpTraced, hb.dropped, hb.netnsScope)
	}
	if !hb.time.Equal(t0.Add(15 * time.Second)) {
		t.Errorf("time = %v", hb.time)
	}
	if !hb.droppedSince.Equal(t0.Add(-time.Hour)) {
		t.Errorf("dropped since %v", hb.droppedSince)
	}
	if len(hb.edges) != 5 || len(hb.listeners) != 4 {
		t.Fatalf("%d edges, %d listeners", len(hb.edges), len(hb.listeners))
	}
	if hb.unixTraced == nil || !*hb.unixTraced {
		t.Errorf("unix traced = %v", hb.unixTraced)
	}
	// The client of a Unix socket: its name, no addresses or port, and its
	// connections only.
	app := process{unit: "app.service", comm: "puma", exe: "/usr/bin/ruby", service: "app", svcNS: "shop"}
	unix := hb.edges[edgeID{role: roleClient, proto: transportUnix, path: "/run/postgresql/.s.PGSQL.5432",
		netns: 4026531840, process: app}]
	if unix == nil {
		t.Fatalf("no Unix client edge in %v", slices.Collect(maps.Keys(hb.edges)))
	}
	if !maps.Equal(maps.Collect(func(yield func(valueKey, float64) bool) {
		for k, p := range unix.values {
			if !yield(k, p.value) {
				return
			}
		}
	}), map[valueKey]float64{
		{metric: metricConnOpened}: 4, {metric: metricConnFailed}: 2, {metric: metricConnCount}: 1,
		{metric: metricConnFailedByReason, errType: "refused"}: 2,
	}) {
		t.Errorf("Unix client edge values = %v", unix.values)
	}
	if !unix.first.Equal(t0.Add(15*time.Second)) || !unix.last.Equal(unix.first) {
		t.Errorf("Unix client edge seen %v..%v", unix.first, unix.last)
	}
	if l := hb.listeners[listenerID{proto: transportUnix, path: "@app/control", netns: 4026531840, process: app}]; l == nil ||
		!l.last.Equal(t0.Add(15*time.Second)) {
		t.Errorf("Unix listener = %+v of %v", l, slices.Collect(maps.Keys(hb.listeners)))
	}
	// srun listens on a port the kernel chose, the other listeners on
	// ports they were bound to.
	for _, l := range hb.listeners {
		if want := l.id.port == 41823; l.id.kernelChosen != want || (want && l.id.service != "srun") {
			t.Errorf("listener %+v: kernel chosen %v, want %v", l.id, l.id.kernelChosen, want)
		}
	}
	// An agent that folds the peers of its servers tells so, and sends their
	// edges with a folded peer.
	folded := 0
	for _, e := range hb.edges {
		if !e.id.folded {
			continue
		}
		folded++
		if e.id.role != roleServer || e.id.peerString() != "0.0.0.0/0" || e.id.port != 443 {
			t.Errorf("folded edge = %+v", e.id)
		}
	}
	if folded != 1 {
		t.Errorf("%d folded edges, want 1", folded)
	}
	if hb.peerFold != foldIn || !slices.Contains(hb.peerInternal, netip.MustParsePrefix("10.0.0.0/8")) ||
		!slices.Contains(hb.peerInternal, netip.MustParsePrefix("fc00::/7")) {
		t.Errorf("fold = %q, internal peers = %v", hb.peerFold, hb.peerInternal)
	}
	var client *edgeInput
	for _, e := range hb.edges {
		if e.id.role == roleClient && e.id.proto == "tcp" {
			client = e
		}
	}
	if client == nil {
		t.Fatal("no TCP client edge")
	}
	want := process{unit: "app.service", comm: "puma", exe: "/usr/bin/ruby", service: "app", svcNS: "shop"}
	if client.id.process != want || client.id.port != 5432 || client.id.peer.String() != "10.0.0.10" ||
		client.id.netns != 4026531840 || client.id.job() != "shop/app" {
		t.Errorf("client edge = %+v", client.id)
	}
	if !client.first.Equal(t0.Add(15*time.Second)) || !client.last.Equal(client.first) {
		t.Errorf("client edge seen %v..%v", client.first, client.last)
	}
	for k, v := range map[valueKey]float64{
		{metric: metricConnOpened}:                                  3,
		{metric: metricConnFailed}:                                  7,
		{metric: metricConnCount}:                                   2,
		{metric: metricRetransmits}:                                 4,
		{metric: metricNetworkIO, dir: "transmit"}:                  100,
		{metric: metricNetworkIO, dir: "receive"}:                   200,
		{metric: metricRTT}:                                         0.0015,
		{metric: metricHandshake}:                                   1.2006,
		{metric: metricSynRetransmits}:                              3,
		{metric: metricConnFailedByReason, errType: "timeout"}:      2,
		{metric: metricConnFailedByReason, errType: errorTypeOther}: 1,
	} {
		if p, ok := client.values[k]; !ok || math.Abs(p.value-v) > 1e-9 || p.start.AsTime() != t0 {
			t.Errorf("%v = %+v, want %v", k, p, v)
		}
	}
	if p := client.values[valueKey{metric: metricRTT}]; p.count != 3 || p.buckets != nil {
		t.Errorf("rtt = %+v", p)
	}
	if p := client.values[valueKey{metric: metricHandshake}]; p.count != 3 ||
		!slices.Equal(p.buckets, []uint64{0, 0, 2, 0, 0, 0, 0, 0, 0, 1, 0}) {
		t.Errorf("handshakes = %+v", p)
	}
	// The agent sends every reason the connector knows, and no other.
	reasons := map[string]bool{}
	for k := range client.values {
		if k.metric == metricConnFailedByReason {
			reasons[k.errType] = true
		}
	}
	if !maps.Equal(reasons, errorTypes) {
		t.Errorf("reasons of the agent = %v, the connector knows %v", reasons, errorTypes)
	}
	// Server edges have none of the metrics of active opens.
	for _, e := range hb.edges {
		for k := range e.values {
			if e.id.role == roleServer && (k.metric == metricHandshake || k.metric == metricSynRetransmits ||
				k.metric == metricConnFailedByReason || k.metric == metricConnFailed) {
				t.Errorf("server edge %+v has %s", e.id, k.metric)
			}
		}
	}
	var names []string
	for i := range hb.agent.Len() {
		names = append(names, hb.agent.At(i).Name())
	}
	if got := strings.Join(names, ","); got != "shawk.agent.up,shawk.agent.udp.traced,shawk.agent.unix.traced,shawk.agent.protocols.classified,shawk.agent.flows.dropped,shawk.agent.cgroup_events.dropped,shawk.agent.container_reads.dropped,shawk.agent.export.failures,shawk.agent.translations.traced,shawk.agent.translations.dropped,shawk.agent.rdma.io,shawk.agent.bpf.run_count,shawk.agent.bpf.run_time" {
		t.Errorf("forwarded agent metrics = %s", got)
	}
	// kube-proxy translates a ClusterIP to a pod, and the host masquerades a
	// container.
	a := netip.MustParseAddr
	for _, id := range []translationID{
		{proto: "tcp", netns: 4026531840, client: a("10.0.0.11"), virtual: a("10.96.0.10"), vport: 5432,
			source: a("10.0.0.11"), backend: a("10.244.1.7"), bport: 6432},
		{proto: "udp", netns: 4026531840, client: a("172.17.0.2"), virtual: a("10.0.0.53"), vport: 53,
			source: a("10.0.0.11"), backend: a("10.0.0.53"), bport: 53},
	} {
		x := hb.translations[id]
		if x == nil {
			t.Errorf("translation %+v not decoded from %v", id, hb.translations)
			continue
		}
		if !x.first.Equal(t0.Add(15*time.Second)) || !x.last.Equal(x.first) {
			t.Errorf("translation %+v seen %v..%v", id, x.first, x.last)
		}
	}
	if len(hb.translations) != 2 || hb.invalid != 0 {
		t.Errorf("%d translations, %d invalid points", len(hb.translations), hb.invalid)
	}
}

func TestPeerNames(t *testing.T) {
	c, _, sink, _ := testConnector(t, func(cfg *Config) {
		cfg.PeerCIDRs = map[string]string{"office-lan": "192.168.10.0/24", "corp": "192.168.0.0/16, 172.20.0.0/16"}
	})
	ts := t0.Add(15 * time.Second)
	// The database host listens on all addresses and serves the app host,
	// which runs an agent, and an office PC without one.
	consume(t, c, sink, tAgent{host: "db-01", addrs: []string{"127.0.0.1", "10.0.0.10"}, time: ts,
		listeners: []tListener{{proto: "tcp", addr: "0.0.0.0", port: 5432, svc: "postgres", unit: "postgresql.service", comm: "postgres"}},
		edges: []tEdge{
			{role: "server", proto: "tcp", local: "10.0.0.10", peer: "10.0.0.11", port: 5432, svc: "postgres", comm: "postgres", opened: 5},
			{role: "server", proto: "tcp", local: "10.0.0.10", peer: "192.168.10.7", port: 5432, svc: "postgres", comm: "postgres", opened: 1},
			{role: "server", proto: "tcp", local: "10.0.0.10", peer: "10.9.9.9", port: 5432, svc: "postgres", comm: "postgres", opened: 1},
			{role: "server", proto: "tcp", local: "127.0.0.1", peer: "127.0.0.1", port: 5432, svc: "postgres", comm: "postgres", opened: 1},
		}})
	out2 := consume(t, c, sink, tAgent{host: "app-01", addrs: []string{"127.0.0.1", "10.0.0.11"}, time: ts,
		edges: []tEdge{
			{role: "client", proto: "tcp", local: "10.0.0.11", peer: "10.0.0.10", port: 5432, svc: "app", ns: "shop", comm: "puma", opened: 3},
			{role: "client", proto: "tcp", local: "10.0.0.11", peer: "93.184.215.14", port: 443, svc: "app", ns: "shop", comm: "puma", opened: 1},
			{role: "client", proto: "tcp", local: "10.0.0.11", peer: "192.168.3.3", port: 80, svc: "app", ns: "shop", comm: "puma", opened: 1},
			{role: "client", proto: "tcp", local: "10.0.0.11", peer: "10.0.0.99", port: 80, svc: "app", ns: "shop", comm: "puma", opened: 1},
			// The listener on the database host's loopback is not this host's.
			{role: "client", proto: "tcp", local: "127.0.0.1", peer: "127.0.0.1", port: 5432, svc: "app", ns: "shop", comm: "puma", opened: 1},
		}})
	peers := map[string]bool{}
	for _, s := range find(out2, metricConnOpened, "shop/app", "*", roleClient, "") {
		peers[s.peer] = true
		if s.instance != "app-01" {
			t.Errorf("instance = %q", s.instance)
		}
	}
	for _, p := range []string{"postgres", "~external", "corp", "~unresolved"} {
		if !peers[p] {
			t.Errorf("client peers %v lack %s", peers, p)
		}
	}
	if len(peers) != 4 {
		t.Errorf("client peers = %v", peers)
	}

	// The server side, now that the app host is known as an agent.
	out := consume(t, c, sink, tAgent{host: "db-01", addrs: []string{"127.0.0.1", "10.0.0.10"}, time: ts.Add(15 * time.Second),
		edges: []tEdge{
			{role: "server", proto: "tcp", local: "10.0.0.10", peer: "10.0.0.11", port: 5432, svc: "postgres", comm: "postgres", opened: 6},
			{role: "server", proto: "tcp", local: "10.0.0.10", peer: "192.168.10.7", port: 5432, svc: "postgres", comm: "postgres", opened: 1},
			{role: "server", proto: "tcp", local: "10.0.0.10", peer: "10.9.9.9", port: 5432, svc: "postgres", comm: "postgres", opened: 1},
			{role: "server", proto: "tcp", local: "127.0.0.1", peer: "127.0.0.1", port: 5432, svc: "postgres", comm: "postgres", opened: 1},
		}})
	got := map[string]float64{}
	for _, s := range find(out, metricConnOpened, "postgres", "*", roleServer, "") {
		got[fmt.Sprintf("%s/%v", s.peer, s.agent)] = s.value
	}
	// The edge from 10.0.0.11 was named ~unresolved while app-01 was
	// unknown; its increase since then goes to the client service of
	// app-01, which has an agent. The loopback client has no known client
	// edge but is on the host itself.
	want := map[string]float64{"office-lan/false": 1, "~unresolved/false": 6, "shop/app/true": 1, "~unresolved/true": 1}
	if !maps.Equal(got, want) {
		t.Errorf("server peers = %v, want %v", got, want)
	}
	// The client side of the app knows that postgres runs on a host with an
	// agent, and the external peer does not.
	for _, s := range find(out2, metricConnOpened, "shop/app", "*", roleClient, "") {
		if wantAgent := s.peer == "postgres" || s.port == 5432; s.agent != wantAgent {
			t.Errorf("client series %s:%d agent = %v", s.peer, s.port, s.agent)
		}
	}
}

func TestCumulativeAggregation(t *testing.T) {
	c, _, sink, now := testConnector(t, nil)
	edge := func(peer string, opened, count int64, start time.Time) tEdge {
		return tEdge{role: "client", proto: "tcp", local: "10.0.0.11", peer: peer, port: 443, svc: "app", comm: "app",
			opened: opened, count: count, tx: opened * 10, rttSum: float64(opened) / 1000, rttCount: uint64(opened), start: start}
	}
	opened := func(out []series) float64 {
		s := find(out, metricConnOpened, "app", "~external", roleClient, "")
		if len(s) != 1 {
			t.Fatalf("connection.opened = %v", s)
		}
		return s[0].value
	}
	gauge := func(out []series) float64 {
		s := find(out, metricConnCount, "app", "~external", roleClient, "")
		if len(s) != 1 {
			t.Fatalf("connection.count = %v", s)
		}
		return s[0].value
	}
	agent := func(edges ...tEdge) tAgent {
		*now = now.Add(15 * time.Second)
		return tAgent{host: "app-01", addrs: []string{"10.0.0.11"}, time: *now, edges: edges}
	}
	// A series that started before the connector is a baseline.
	old := t0.Add(-2 * time.Hour)
	out := consume(t, c, sink, agent(edge("1.1.1.1", 100, 2, old)))
	if v := opened(out); v != 0 {
		t.Errorf("baseline = %v", v)
	}
	if v := gauge(out); v != 2 {
		t.Errorf("open connections = %v", v)
	}
	// Two peer addresses fold into one series. A series that started in
	// the interval starts at the end of the previous one, and counts whole.
	prev := *now
	out = consume(t, c, sink, agent(edge("1.1.1.1", 103, 1, old), edge("2.2.2.2", 5, 1, prev)))
	if v := opened(out); v != 8 {
		t.Errorf("after two inputs = %v, want 8", v)
	}
	if v := gauge(out); v != 2 {
		t.Errorf("open connections = %v", v)
	}
	// An input disappears: the output does not decrease.
	out = consume(t, c, sink, agent(edge("2.2.2.2", 6, 0, prev)))
	if v := opened(out); v != 9 {
		t.Errorf("after an input disappeared = %v, want 9", v)
	}
	if v := gauge(out); v != 0 {
		t.Errorf("open connections = %v", v)
	}
	// The agent restarts: its counters start again.
	out = consume(t, c, sink, agent(edge("2.2.2.2", 2, 0, *now)))
	if v := opened(out); v != 11 {
		t.Errorf("after a restart = %v, want 11", v)
	}
	rtt := find(out, metricRTT, "app", "~external", roleClient, "")
	if len(rtt) != 1 || rtt[0].count != 11 {
		t.Errorf("rtt = %+v", rtt)
	}
	tx := find(out, metricNetworkIO, "app", "~external", roleClient, "transmit")
	if len(tx) != 1 || tx[0].value != 110 {
		t.Errorf("bytes = %+v", tx)
	}

	// An output series without input is sent until the TTL, then dropped.
	*now = now.Add(14 * time.Minute)
	out = consume(t, c, sink, tAgent{host: "app-01", addrs: []string{"10.0.0.11"}, time: *now})
	if v := opened(out); v != 11 {
		t.Errorf("without input = %v", v)
	}
	*now = now.Add(2 * time.Minute)
	out = consume(t, c, sink, tAgent{host: "app-01", addrs: []string{"10.0.0.11"}, time: *now})
	if s := find(out, metricConnOpened, "app", "*", roleClient, ""); len(s) != 0 {
		t.Errorf("expired series still sent: %v", s)
	}
	if s := find(out, metricAgentUp, "shawk-agent", "", "", ""); len(s) != 1 || s[0].instance != "app-01" {
		t.Errorf("agent metrics = %v", s)
	}
	if s := find(out, metricAgentSegmentStart, "shawk-agent", "", "", ""); len(s) != 0 {
		t.Error("segment.start forwarded")
	}
}

// The series of containers of one unit that differ in container.id only,
// such as replicas on the network of the host or a container and the one
// that replaced it, are separate inputs of one output (#104).
func TestContainersOfOneUnit(t *testing.T) {
	c, _, sink, now := testConnector(t, nil)
	edge := func(id string, opened, count int64, start time.Time) tEdge {
		return tEdge{role: "client", proto: "tcp", local: "10.0.0.11", peer: "1.1.1.1", port: 443, svc: "web",
			unit: "docker/shop/web", comm: "node", containerID: id, opened: opened, count: count, start: start}
	}
	value := func(out []series, metric string) float64 {
		s := find(out, metric, "web", "~external", roleClient, "")
		if len(s) != 1 {
			t.Fatalf("%s = %v", metric, s)
		}
		return s[0].value
	}
	agent := func(edges ...tEdge) tAgent {
		*now = now.Add(15 * time.Second)
		return tAgent{host: "app-01", addrs: []string{"10.0.0.11"}, time: *now, edges: edges}
	}
	start := *now
	consume(t, c, sink, agent(edge("bbbb", 10, 2, start), edge("aaaa", 10, 2, start)))
	out := consume(t, c, sink, agent(edge("bbbb", 20, 2, start), edge("aaaa", 20, 3, start)))
	if v := value(out, metricConnOpened); v != 40 {
		t.Errorf("connection.opened of two replicas = %v, want 40", v)
	}
	if v := value(out, metricConnCount); v != 5 {
		t.Errorf("connection.count of two replicas = %v, want 5", v)
	}
	// bbbb stopped; its idle series is still sent, frozen, and sorts after
	// the series of its replacement cccc.
	next := *now
	out = consume(t, c, sink, agent(edge("bbbb", 20, 0, start), edge("aaaa", 20, 0, start), edge("cccc", 5, 4, next)))
	if v := value(out, metricConnOpened); v != 45 {
		t.Errorf("connection.opened after a replacement = %v, want 45", v)
	}
	if v := value(out, metricConnCount); v != 4 {
		t.Errorf("connection.count after a replacement = %v, want 4", v)
	}
}

func TestMaxPeers(t *testing.T) {
	c, _, sink, _ := testConnector(t, func(cfg *Config) { cfg.MaxPeers = 2 })
	var edges []tEdge
	for i, peer := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"} {
		edges = append(edges, tEdge{role: "client", proto: "tcp", local: "10.0.0.11", peer: peer, port: int64(443 + i),
			svc: "app", comm: "app", opened: 1, start: t0})
	}
	c.resolver.load(peerRows{endpoints: []endpointRow{
		{key: endpointKey{addrOf("1.1.1.1"), 443, "tcp"}, endpoint: endpoint{host: "x", service: "a"}},
		{key: endpointKey{addrOf("2.2.2.2"), 444, "tcp"}, endpoint: endpoint{host: "x", service: "b"}},
		{key: endpointKey{addrOf("3.3.3.3"), 445, "tcp"}, endpoint: endpoint{host: "x", service: "c"}},
		{key: endpointKey{addrOf("4.4.4.4"), 446, "tcp"}, endpoint: endpoint{host: "x", service: "d"}},
	}}, t0)
	out := consume(t, c, sink, tAgent{host: "app-01", time: t0.Add(15 * time.Second), edges: edges})
	peers := map[string]int{}
	for _, s := range find(out, metricConnOpened, "app", "*", roleClient, "") {
		peers[s.peer]++
	}
	if len(peers) != 3 || peers["~other"] != 2 {
		t.Errorf("peers = %v, want two named and two folded series", peers)
	}
}

func TestWrites(t *testing.T) {
	c, st, sink, now := testConnector(t, nil)
	edge := tEdge{role: "client", proto: "tcp", local: "10.0.0.11", peer: "10.0.0.10", port: 5432, svc: "app",
		unit: "app.service", comm: "puma", exe: "/usr/bin/ruby", opened: 1, first: t0.Add(15 * time.Second)}
	ta := tAgent{host: "app-01", machineID: "m1", addrs: []string{"10.0.0.11"}, time: t0.Add(15 * time.Second),
		segment: t0.Add(-time.Hour), edges: []tEdge{edge},
		listeners: []tListener{{proto: "tcp", addr: "0.0.0.0", port: 8080, svc: "app", unit: "app.service", comm: "puma"},
			{proto: "udp", addr: "0.0.0.0", port: 68}}}
	consume(t, c, sink, ta)
	c.flush(context.Background())
	if len(st.writes) != 1 {
		t.Fatalf("%d writes", len(st.writes))
	}
	h := st.writes[0]
	if h.key != hostKey("m1", "app-01") || h.machineID != "m1" || len(h.edges) != 1 || len(h.listeners) != 2 ||
		len(h.processes) != 1 || len(h.addrs) != 1 || len(h.sessions) != 1 {
		t.Fatalf("changes = %+v", h)
	}
	// The heartbeat is the time the connector received the request; the
	// agent's clock is 15 seconds ahead. The connector has not seen the
	// host before: the session starts no earlier than the shortest idle TTL
	// of an agent before the request, whose edges it is sure to receive.
	if s := h.sessions[ta.time.Add(-minAgentIdleTTL)]; s == nil || !s.lastHeartbeat.Equal(*now) || s.clockSkew != -15*time.Second ||
		s.netnsScope != "all" {
		t.Errorf("session = %+v (%v)", s, h.sessions)
	}
	if !h.last.Equal(*now) {
		t.Errorf("host last seen %v, want the time of receipt", h.last)
	}
	for k := range h.listeners {
		if k.port == 68 && k.procKey != (procKey{}) {
			t.Errorf("a listener without owner has a process: %+v", k)
		}
	}

	// The edge is still sent but idle: it is not written again.
	*now = now.Add(15 * time.Second)
	ta.time = ta.time.Add(15 * time.Second)
	ta.edges[0].last = t0.Add(15 * time.Second)
	consume(t, c, sink, ta)
	c.flush(context.Background())
	if h := st.writes[1]; len(h.edges) != 0 || len(h.sessions) != 1 {
		t.Errorf("idle edge written again: %+v", h)
	}

	// A failed write is retried with the newer changes merged.
	st.fail = true
	ta.time = ta.time.Add(15 * time.Second)
	ta.edges[0].last = ta.time
	consume(t, c, sink, ta)
	c.flush(context.Background())
	st.fail = false
	ta.time = ta.time.Add(15 * time.Second)
	ta.edges[0].last = ta.time
	consume(t, c, sink, ta)
	c.flush(context.Background())
	h = st.writes[len(st.writes)-1]
	for _, s := range h.edges {
		if !s.first.Equal(t0.Add(15*time.Second)) || !s.last.Equal(ta.time) {
			t.Errorf("merged edge span = %+v", s)
		}
	}
}

func TestMigrateOnStart(t *testing.T) {
	c, st, _, _ := testConnector(t, func(cfg *Config) { cfg.Postgres.Migrate = true })
	if st.migrated != 1 || !c.ready {
		t.Errorf("migrated %d times", st.migrated)
	}
}

func TestNarrowestCIDRWins(t *testing.T) {
	ps, err := parsePeerCIDRs(map[string]string{"wide": "10.0.0.0/8", "narrow": "10.1.0.0/16", "host": "10.1.2.3/32"})
	if err != nil {
		t.Fatal(err)
	}
	r := newResolver(ps, nil)
	for addr, want := range map[string]string{"10.1.2.3": "host", "10.1.9.9": "narrow", "10.9.9.9": "wide",
		"172.16.0.1": "~unresolved", "100.64.0.1": "~unresolved", "fd00::1": "~unresolved", "2001:db8::1": "~external"} {
		if got := r.classify(addrOf(addr)); got != want {
			t.Errorf("classify(%s) = %s, want %s", addr, got, want)
		}
	}
}

func TestPruneSchedule(t *testing.T) {
	c, st, _, now := testConnector(t, nil)
	c.pruneIfDue(context.Background())
	c.pruneIfDue(context.Background())
	if len(st.prunes) != 1 {
		t.Errorf("pruned %d times at once", len(st.prunes))
	}
	*now = now.Add(time.Hour)
	c.pruneIfDue(context.Background())
	if len(st.prunes) != 2 {
		t.Errorf("pruned %d times after an hour", len(st.prunes))
	}

	c, st, _, _ = testConnector(t, func(cfg *Config) { cfg.Retention = 0 })
	c.pruneIfDue(context.Background())
	if len(st.prunes) != 0 {
		t.Error("pruned with retention 0")
	}
}

// TestPruneJobsSchedule: the rows of Slurm jobs are pruned on their own
// only when job_retention is shorter than retention, zero keeping rows
// forever, once an hour like the others, and each by its own retention.
func TestPruneJobsSchedule(t *testing.T) {
	const day = 24 * time.Hour
	for _, tc := range []struct {
		name            string
		retention, jobs time.Duration
		// The retentions of the prunes of an hour.
		prunes, jobPrunes []time.Duration
	}{
		{"unset", 400 * day, 0, []time.Duration{400 * day}, nil},
		{"as retention", 400 * day, 400 * day, []time.Duration{400 * day}, nil},
		{"shorter", 400 * day, 14 * day, []time.Duration{400 * day}, []time.Duration{14 * day}},
		{"retention forever", 0, 14 * day, nil, []time.Duration{14 * day}},
		{"both forever", 0, 0, nil, nil},
	} {
		c, st, _, now := testConnector(t, func(cfg *Config) {
			cfg.Retention = tc.retention
			cfg.JobRetention = tc.jobs
		})
		c.refreshIfDue(context.Background())
		c.pruneIfDue(context.Background())
		c.pruneIfDue(context.Background())
		if !slices.Equal(st.prunes, tc.prunes) || !slices.Equal(st.jobPrunes, tc.jobPrunes) {
			t.Errorf("%s: pruned by %v, and jobs by %v; want %v and %v", tc.name, st.prunes, st.jobPrunes, tc.prunes, tc.jobPrunes)
		}
		*now = now.Add(time.Hour)
		c.pruneIfDue(context.Background())
		if len(st.prunes) != 2*len(tc.prunes) || len(st.jobPrunes) != 2*len(tc.jobPrunes) {
			t.Errorf("%s: pruned by %v, and jobs by %v after an hour", tc.name, st.prunes, st.jobPrunes)
		}
	}
}

// jobPruneConnector returns a connector of testConnector that prunes by
// retention and by job_retention; its write interval is an hour.
func jobPruneConnector(t *testing.T) (*shawkConnector, *fakeStore, *time.Time) {
	t.Helper()
	c, st, _, now := testConnector(t, func(cfg *Config) {
		cfg.Retention = 400 * 24 * time.Hour
		cfg.JobRetention = 14 * 24 * time.Hour
	})
	return c, st, now
}

// wantPrunes checks how many times a step pruned, and forgets the calls.
func wantPrunes(t *testing.T, step string, st *fakeStore, prunes, jobPrunes int) {
	t.Helper()
	if len(st.prunes) != prunes || len(st.jobPrunes) != jobPrunes {
		t.Errorf("%s: pruned %d times, and jobs %d times; want %d and %d", step, len(st.prunes), len(st.jobPrunes), prunes, jobPrunes)
	}
	st.prunes, st.jobPrunes = nil, nil
}

// TestPruneError: after a prune that fails, both run again at the next
// tick rather than an hour later.
func TestPruneError(t *testing.T) {
	for _, tc := range []struct {
		name      string
		jobs      bool // the prune that fails
		jobPrunes int  // of the tick in which it fails
	}{
		{"prune", false, 0},
		{"pruneJobs", true, 1},
	} {
		c, st, now := jobPruneConnector(t)
		ctx := context.Background()
		st.onPrune = func(jobs bool) (int64, error) {
			if jobs == tc.jobs {
				return 0, errFake
			}
			return 0, nil
		}
		c.tick(ctx)
		wantPrunes(t, tc.name+" failing", st, 1, tc.jobPrunes)
		st.onPrune = nil
		*now = now.Add(time.Minute)
		c.tick(ctx)
		wantPrunes(t, tc.name+" after the failure", st, 1, 1)
		*now = now.Add(time.Minute)
		c.tick(ctx)
		wantPrunes(t, tc.name+" done", st, 0, 0)
	}
}

// TestPruneBatches: a prune goes on while its batches are full, and ends at
// a partial one, also when rows expire all the time.
func TestPruneBatches(t *testing.T) {
	c, st, now := jobPruneConnector(t)
	ctx := context.Background()
	st.onPrune = func(jobs bool) (int64, error) {
		n, full := len(st.prunes), 1
		if jobs {
			n, full = len(st.jobPrunes), 2
		}
		switch {
		case n <= full:
			return pruneBatch, nil
		case n < 100:
			return 1, nil
		}
		return 0, nil
	}
	c.tick(ctx)
	wantPrunes(t, "a backlog", st, 2, 3)
	*now = now.Add(time.Minute)
	c.tick(ctx)
	wantPrunes(t, "after it", st, 0, 0)
}

// TestPruneTimeBound: the prunes of a tick end together after a write
// interval, between two batches, and go on at the next tick. One that
// takes longer than that does not keep the other from advancing.
func TestPruneTimeBound(t *testing.T) {
	c, st, now := jobPruneConnector(t)
	ctx := context.Background()
	left := map[bool]int{false: 4, true: 5} // full batches, by whether of jobs
	st.onPrune = func(jobs bool) (int64, error) {
		*now = now.Add(20 * time.Minute)
		if left[jobs] > 0 {
			left[jobs]--
			return pruneBatch, nil
		}
		return 0, nil
	}
	c.tick(ctx)
	wantPrunes(t, "first tick", st, 3, 0)
	c.tick(ctx)
	wantPrunes(t, "second tick", st, 2, 1)
	c.tick(ctx)
	wantPrunes(t, "third tick", st, 1, 2)
	c.tick(ctx)
	wantPrunes(t, "fourth tick", st, 1, 2)
	c.tick(ctx)
	wantPrunes(t, "fifth tick", st, 1, 1)
	c.tick(ctx)
	wantPrunes(t, "done", st, 0, 0)

	*now = now.Add(time.Hour)
	st.onPrune = func(bool) (int64, error) {
		*now = now.Add(2 * time.Hour)
		return 0, nil
	}
	c.tick(ctx)
	wantPrunes(t, "a slow prune", st, 1, 1)
}

// A database timeout can cancel every rebuild before the connector's own
// deadline. Ordinary retention must still run between attempts.
func TestPruneBetweenFailedRebuilds(t *testing.T) {
	c, st, now := jobPruneConnector(t)
	logs := observe(c)
	st.refreshErr = errRebuildNeeded
	st.onRebuild = func(context.Context) error {
		return &pgconn.PgError{Code: "57014", Message: "canceling statement due to statement timeout"}
	}
	for i := range 3 {
		c.tick(t.Context())
		waitForRebuild(t, c)
		if i == 0 {
			wantPrunes(t, "first attempt", st, 0, 0)
		} else {
			wantPrunes(t, "retry", st, 1, 0)
		}
		got := logs.TakeAll()
		if len(got) != 1 || !strings.Contains(got[0].Message, "statement_timeout") ||
			!strings.Contains(got[0].Message, "SELECT shawk.refresh_known_dependencies()") {
			t.Fatalf("missing recovery instructions after server cancellation: %v", got)
		}
		*now = now.Add(time.Minute)
	}
}

// TestPruneJobsWaitsForRefresh: the rows of Slurm jobs are not pruned until
// the history of dependencies was refreshed under the rules of ports of
// the connector; the prune by retention does not wait.
func TestPruneJobsWaitsForRefresh(t *testing.T) {
	ctx := context.Background()
	c, st, now := jobPruneConnector(t)
	st.refreshErr = errFake
	c.tick(ctx)
	wantPrunes(t, "a refresh that fails", st, 1, 0)
	st.refreshErr = nil
	*now = now.Add(time.Minute)
	c.tick(ctx)
	wantPrunes(t, "refreshed", st, 1, 1)
	// A refresh that fails later does not stop it.
	st.refreshErr = errFake
	*now = now.Add(time.Hour)
	c.tick(ctx)
	wantPrunes(t, "a later refresh that fails", st, 1, 1)

	// The rules of ports could not be written.
	c, st, now = jobPruneConnector(t)
	c.cidrsSynced, st.syncErr = false, errFake
	c.tick(ctx)
	wantPrunes(t, "refreshed under the former rules", st, 1, 0)
	st.syncErr = nil
	*now = now.Add(time.Minute)
	c.tick(ctx)
	wantPrunes(t, "rules written", st, 1, 0)
	*now = now.Add(refreshInterval)
	c.tick(ctx)
	wantPrunes(t, "refreshed under the new rules", st, 1, 1)
}

// TestSharedAddresses checks that an address several hosts hold at once,
// such as the gateway of a container bridge, is resolved on the host
// itself only.
func TestSharedAddresses(t *testing.T) {
	c, _, sink, _ := testConnector(t, nil)
	ts := t0.Add(15 * time.Second)
	bridge := "172.17.0.1"
	// db-01 serves postgres on its bridge address; app-01 has the same
	// bridge address and a container that connects to its own bridge.
	consume(t, c, sink, tAgent{host: "db-01", addrs: []string{"10.0.0.10", bridge}, time: ts,
		listeners: []tListener{{proto: "tcp", addr: "0.0.0.0", port: 5432, svc: "postgres", comm: "postgres"}}})
	out := consume(t, c, sink, tAgent{host: "app-01", addrs: []string{"10.0.0.11", bridge}, time: ts,
		listeners: []tListener{{proto: "tcp", addr: bridge, port: 8080, svc: "proxy", comm: "proxy"}},
		edges: []tEdge{
			{role: "client", proto: "tcp", local: "172.17.0.2", peer: bridge, port: 5432, svc: "app", comm: "app", opened: 1},
			{role: "client", proto: "tcp", local: "172.17.0.2", peer: bridge, port: 8080, svc: "app", comm: "app", opened: 1},
			{role: "client", proto: "tcp", local: "10.0.0.11", peer: "10.0.0.10", port: 5432, svc: "app", comm: "app", opened: 1},
			{role: "server", proto: "tcp", local: "10.0.0.11", peer: bridge, port: 9000, svc: "app", comm: "app", opened: 1},
		}})
	got := map[string]bool{}
	for _, s := range find(out, metricConnOpened, "app", "*", "*", "") {
		got[fmt.Sprintf("%s:%d %s/%v", s.role, s.port, s.peer, s.agent)] = true
	}
	want := map[string]bool{
		// postgres on db-01's copy of the bridge address is not app-01's.
		"client:5432 ~unresolved/true": true,
		// The unique address of db-01 still resolves across hosts.
		"client:5432 postgres/true":    true,
		"client:8080 proxy/true":       true,
		"server:9000 ~unresolved/true": true,
	}
	if !maps.Equal(got, want) {
		t.Errorf("series = %v, want %v", got, want)
	}
}

// TestRejectedRowsAreDropped: changes that PostgreSQL rejects are dropped
// rather than written again at every flush, which would block the host for
// good.
func TestRejectedRowsAreDropped(t *testing.T) {
	c, st, sink, _ := testConnector(t, nil)
	consume(t, c, sink, tAgent{host: "app-01", addrs: []string{"fe80::1%eth0", "10.0.0.11"}, time: t0.Add(15 * time.Second)})
	h := c.changes.pending[hostKey("", "app-01")]
	for a := range h.addrs {
		if a.Zone() != "" {
			t.Errorf("address with a zone kept: %s", a)
		}
	}
	st.err = &pgconn.PgError{Code: "22P02", Message: "invalid input syntax"}
	c.flush(context.Background())
	if n := c.changes.pendingSize(); n != 0 {
		t.Errorf("%d rejected rows kept", n)
	}
	consume(t, c, sink, tAgent{host: "app-01", addrs: []string{"10.0.0.11"}, time: t0.Add(30 * time.Second)})
	st.err = fmt.Errorf("connection refused")
	c.flush(context.Background())
	if n := c.changes.pendingSize(); n == 0 {
		t.Error("changes dropped after a transient failure")
	}
}

// TestDataErrorForgetsAcceptedSpans: after changes are dropped, the edges
// the agent still sends are written again, and the next session of the
// host starts after the dropped one, so that it does not cover the loss.
func TestDataErrorForgetsAcceptedSpans(t *testing.T) {
	c, st, sink, now := testConnector(t, nil)
	edge := tEdge{role: "client", proto: "tcp", local: "10.0.0.11", peer: "10.0.0.10", port: 5432,
		svc: "app", comm: "app", opened: 1, last: t0}
	ta := tAgent{host: "app-01", addrs: []string{"10.0.0.11"}, time: *now, segment: t0.Add(-time.Hour), edges: []tEdge{edge}}
	consume(t, c, sink, ta)
	c.flush(context.Background())
	first := st.writes[0]
	var session time.Time
	for s := range first.sessions {
		session = s
	}

	st.err = &pgconn.PgError{Code: "22021"}
	*now = now.Add(15 * time.Second)
	ta.time = *now
	ta.edges[0].last = *now
	consume(t, c, sink, ta)
	c.flush(context.Background()) // dropped
	st.err = nil

	// The edge is idle since; it is still sent and written again.
	*now = now.Add(15 * time.Second)
	ta.time = *now
	consume(t, c, sink, ta)
	c.flush(context.Background())
	h := st.writes[len(st.writes)-1]
	if len(h.edges) != 1 {
		t.Errorf("the idle edge was not written again: %+v", h.edges)
	}
	for s := range h.sessions {
		if !s.After(session) {
			t.Errorf("the session continues over the dropped changes: %v, then %v", session, s)
		}
	}
}

// TestDataErrorWhileWriting: requests of a host that arrive while its
// changes are being written skip the edges those changes hold as accepted.
// When PostgreSQL then rejects the changes, the sessions of those requests,
// already pending, start no earlier than the next one does, and one that
// ended before is not written: otherwise the session would cover the time
// of edges dropped that the agent does not send again.
func TestDataErrorWhileWriting(t *testing.T) {
	for _, tc := range []struct {
		name  string
		write time.Duration // how long the rejected write takes
	}{
		{"slow", 5 * time.Minute}, // the floor passes the heartbeat of the pending session
		{"fast", time.Minute},     // the floor stays before it
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, st, sink, now := testConnector(t, nil)
			edge := tEdge{role: "client", proto: "tcp", local: "10.0.0.11", peer: "10.0.0.10", port: 5432,
				svc: "app", comm: "app", opened: 1, last: t0}
			ta := tAgent{host: "app-01", addrs: []string{"10.0.0.11"}, time: *now, segment: t0.Add(-time.Hour), edges: []tEdge{edge}}
			consume(t, c, sink, ta)
			c.flush(context.Background())

			// An edge active once, in the changes PostgreSQL will reject.
			*now = t0.Add(15 * time.Second)
			ta.time = *now
			ta.edges = append(ta.edges, tEdge{role: "client", proto: "tcp", local: "10.0.0.11", peer: "10.0.0.20", port: 443,
				svc: "app", comm: "app", opened: 1, last: *now})
			consume(t, c, sink, ta)

			entered := make(chan struct{})
			release := make(chan error)
			st.mu.Lock()
			st.hold = func(*hostChanges) error {
				entered <- struct{}{}
				return <-release
			}
			st.mu.Unlock()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c.flush(context.Background())
			}()
			<-entered // the changes were taken and are being written

			*now = t0.Add(30 * time.Second)
			ta.time = *now
			consume(t, c, sink, ta)

			*now = t0.Add(15*time.Second + tc.write)
			release <- &pgconn.PgError{Code: "22021"}
			<-done
			st.mu.Lock()
			st.hold = nil
			st.mu.Unlock()
			// The floor the drop set, by the clock of the agent (no skew).
			floor := now.Add(-minAgentIdleTTL)

			c.flush(context.Background())
			*now = now.Add(15 * time.Second)
			ta.time = *now
			consume(t, c, sink, ta)
			c.flush(context.Background())

			resumed := false
			for i, w := range st.writes[1:] {
				for start, s := range w.sessions {
					t.Logf("write %d: session started %v, last heartbeat %v", i+2, start.Sub(t0), s.lastHeartbeat.Sub(t0))
					if start.Before(floor) {
						t.Errorf("a session written after the drop starts at %v, before the floor %v: it covers the dropped changes",
							start.Sub(t0), floor.Sub(t0))
					}
					resumed = resumed || start.Equal(floor)
				}
			}
			if !resumed {
				t.Errorf("no session starts at the floor %v after the drop", floor.Sub(t0))
			}
		})
	}
}

// TestDownstreamErrorNotReturned: an error of the pipeline to Prometheus is
// not returned to the agent, which would count a failed export although
// PostgreSQL has the data.
func TestDownstreamErrorNotReturned(t *testing.T) {
	cfg := createDefaultConfig()
	cfg.Postgres.DSN = "postgres://unused"
	next := consumertest.NewErr(errors.New("prometheus is down"))
	c, err := newConnector(connectortest.NewNopSettings(Type), cfg, next)
	if err != nil {
		t.Fatal(err)
	}
	c.newStore = func(context.Context, string) (store, error) { return &fakeStore{}, nil }
	if err := c.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Shutdown(context.Background()) })
	md := tAgent{host: "app-01", time: time.Now(), edges: []tEdge{{role: "client", proto: "tcp", local: "10.0.0.11",
		peer: "1.1.1.1", port: 443, svc: "app", comm: "app", opened: 1}}}.metrics()
	if err := c.ConsumeMetrics(context.Background(), md); err != nil {
		t.Errorf("ConsumeMetrics returned the error of the next consumer: %v", err)
	}
}

// TestSchemaVersionChecked: a connector that does not migrate waits until
// the schema is at least its own version before it writes.
func TestSchemaVersionChecked(t *testing.T) {
	cfg := createDefaultConfig()
	cfg.Postgres.DSN = "postgres://unused"
	st := &fakeStore{behind: 1}
	c, err := newConnector(connectortest.NewNopSettings(Type), cfg, new(consumertest.MetricsSink))
	if err != nil {
		t.Fatal(err)
	}
	c.newStore = func(context.Context, string) (store, error) { return st, nil }
	if err := c.Start(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Shutdown(context.Background()) })
	if c.prepareSchemaOnly(context.Background()) {
		t.Error("writes proceed on an older schema")
	}
	st.mu.Lock()
	st.behind = 0
	st.mu.Unlock()
	if !c.prepare(context.Background()) {
		t.Error("writes wait on a current schema")
	}
}

// TestPeerCIDRsSynced: PostgreSQL names peers without a service like the
// connector, from the peer_cidrs the connector writes.
func TestPeerCIDRsSynced(t *testing.T) {
	_, st, _, _ := testConnector(t, func(cfg *Config) { cfg.PeerCIDRs = map[string]string{"office-lan": "192.168.10.0/24"} })
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.cidrs) != 1 || st.cidrs[0].name != "office-lan" {
		t.Errorf("peer_cidrs written: %+v", st.cidrs)
	}
}

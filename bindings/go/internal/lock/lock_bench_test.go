package lock

import (
	"encoding/json"
	"fmt"
	"testing"

	"latchet.dev/latchet/internal/wire"
)

func buildScaleFixture(peerCount, ruleCount int) (*NetworkLock, *wire.Netmap, uint64) {
	const now = uint64(1_760_000_000)
	netPriv, netPub := testKeyPair(0x01)
	admitPriv, admitPub := testKeyPair(0x02)
	_, selfKey := testKeyPair(0x03)

	selfGrant, selfGrantSig := makeGrant(netPriv, admitPub, 0x01, []string{"agent", "api"}, 1, 1, "", nil)
	tok := &wire.JoinToken{
		Locked: true,
		Lock: &wire.JoinLock{
			NetworkKey:     netPub,
			Grant:          selfGrant,
			GrantSignature: selfGrantSig,
			AdmissionKey:   marshalPKCS8v2(admitPriv),
		},
	}
	nl, err := FromToken(tok, selfKey, "self-node", now)
	if err != nil {
		panic(err)
	}

	// Shared grants per tag cohort (maxMembers large enough for all peers in cohort).
	const cohorts = 16
	cohortGrants := make([]wire.LockGrant, cohorts)
	cohortGrantSigs := make([][64]byte, cohorts)
	for c := range cohorts {
		tags := []string{fmt.Sprintf("svc-s%d", c%8), fmt.Sprintf("tier-%d", c)}
		cohortGrants[c], cohortGrantSigs[c] = makeGrant(
			netPriv, admitPub, byte(0x10+c), tags, 1, uint16(peerCount), "", nil,
		)
	}

	peers := make([]wire.Peer, 0, peerCount)
	for i := range peerCount {
		var key wire.NodeID
		key[0] = byte(i >> 8)
		key[1] = byte(i)
		key[2] = 0x55
		name := fmt.Sprintf("peer-%05d", i)
		c := i % cohorts
		proof := makePeerProof(netPriv, admitPriv, cohortGrants[c], cohortGrantSigs[c], key, name, now, nil)
		peers = append(peers, wire.Peer{
			Key:  key,
			Name: name,
			Lock: proof,
		})
	}

	type jsonRule struct {
		Src   []string `json:"src"`
		Dst   []string `json:"dst"`
		Ports []string `json:"ports"`
	}
	type jsonEndpoint struct {
		Name       string   `json:"name"`
		Gateway    string   `json:"gateway"`
		Listen     string   `json:"listen"`
		Target     string   `json:"target"`
		Port       string   `json:"port"`
		AllowCIDRs []string `json:"allow_cidrs"`
		ExpiresAt  *string  `json:"expires_at"`
	}
	type jsonRoute struct {
		Name    string   `json:"name"`
		Via     []string `json:"via"`
		Targets []string `json:"targets"`
		Ports   []string `json:"ports"`
		Src     []string `json:"src"`
	}
	type jsonDoc struct {
		Rules     []jsonRule     `json:"rules"`
		Tests     []any          `json:"tests"`
		Endpoints []jsonEndpoint `json:"endpoints"`
		Routes    []jsonRoute    `json:"routes"`
	}

	rules := make([]jsonRule, 0, ruleCount)
	for i := range ruleCount {
		c := (i / 4) % cohorts
		switch i % 4 {
		case 0:
			rules = append(rules, jsonRule{
				Src:   []string{"tag:agent"},
				Dst:   []string{fmt.Sprintf("tag:tier-%d", c), fmt.Sprintf("tag:svc-s%d", c%8)},
				Ports: []string{fmt.Sprintf("tcp:%d", 8000+(i%100))},
			})
		case 1:
			rules = append(rules, jsonRule{
				Src:   []string{fmt.Sprintf("tag:tier-%d", c)},
				Dst:   []string{"tag:api"},
				Ports: []string{"tcp:443"},
			})
		case 2:
			rules = append(rules, jsonRule{
				Src:   []string{fmt.Sprintf("node:peer-%05d", i%peerCount)},
				Dst:   []string{"node:self-node"},
				Ports: []string{"tcp:9000"},
			})
		default:
			rules = append(rules, jsonRule{
				Src:   []string{"tag:unrelated"},
				Dst:   []string{fmt.Sprintf("tag:tier-%d", c)},
				Ports: []string{"tcp:80"},
			})
		}
	}

	endpoints := make([]jsonEndpoint, 0, 16)
	for i := range 16 {
		endpoints = append(endpoints, jsonEndpoint{
			Name:       fmt.Sprintf("ep-%02d", i),
			Gateway:    "node:self-node",
			Listen:     fmt.Sprintf("tcp:%d", 10000+i),
			Target:     fmt.Sprintf("node:peer-%05d", i),
			Port:       "tcp:8080",
			AllowCIDRs: []string{"10.0.0.0/8"},
		})
	}

	routes := []jsonRoute{
		{
			Name:    "rt-out",
			Via:     []string{"node:peer-00001"},
			Targets: []string{"10.20.0.0/16"},
			Ports:   []string{"tcp:443"},
			Src:     []string{"tag:agent"},
		},
		{
			Name:    "rt-in",
			Via:     []string{"node:self-node"},
			Targets: []string{"10.30.0.0/16"},
			Ports:   []string{"tcp:443"},
			Src:     []string{"tag:tier-0", "tag:tier-1"},
		},
	}

	docBytes, merr := json.Marshal(jsonDoc{
		Rules:     rules,
		Tests:     []any{},
		Endpoints: endpoints,
		Routes:    routes,
	})
	if merr != nil {
		panic(merr)
	}
	policy := makeSignedPolicy(netPriv, 1, string(docBytes), nil, nil, 0, nil)
	nm := baseNetmap(selfKey, "self-node", policy, peers)
	// Add outside-suffix custom names referencing peers.
	for i := range 32 {
		nm.Names = append(nm.Names, wire.NameEntry{
			Name:    fmt.Sprintf("ext-%02d.example.com", i),
			Targets: []wire.NodeID{peers[i].Key, peers[(i+100)%peerCount].Key},
		})
	}
	return nl, nm, now
}

func cloneNetmap(src *wire.Netmap) *wire.Netmap {
	dst := *src
	dst.Peers = make([]wire.Peer, len(src.Peers))
	copy(dst.Peers, src.Peers)
	if len(src.Names) > 0 {
		dst.Names = make([]wire.NameEntry, len(src.Names))
		for i, n := range src.Names {
			targets := make([]wire.NodeID, len(n.Targets))
			copy(targets, n.Targets)
			dst.Names[i] = wire.NameEntry{Name: n.Name, Targets: targets}
		}
	}
	return &dst
}

func BenchmarkApplyToMapScale(b *testing.B) {
	cases := []struct {
		name  string
		peers int
		rules int
	}{
		{"5k_peers_1k_rules", 5000, 1000},
		{"10k_peers_4k_rules", 10000, 4096},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			nl, template, now := buildScaleFixture(tc.peers, tc.rules)
			// Warm up once to populate the proof cache.
			warmup := cloneNetmap(template)
			if err := nl.ApplyToMap(warmup, now); err != nil {
				b.Fatalf("warmup ApplyToMap failed: %v", err)
			}
			if len(warmup.Peers) != tc.peers {
				b.Fatalf("expected %d kept peers, got %d", tc.peers, len(warmup.Peers))
			}
			b.ResetTimer()
			for range b.N {
				b.StopTimer()
				m := cloneNetmap(template)
				b.StartTimer()
				if err := nl.ApplyToMap(m, now); err != nil {
					b.Fatalf("ApplyToMap failed: %v", err)
				}
			}
		})
	}
}

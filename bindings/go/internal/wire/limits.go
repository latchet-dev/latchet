package wire

// Limits of the protocol. A receiver enforces them before it allocates.
const (
	MaxControlFrame      = 1 << 20
	MaxInflightRequests  = 64
	MaxJoinToken         = 3584
	MaxJoinTokenPayload  = 2560
	MaxExtraEndpoints    = 4
	MaxNotice            = 512
	MinJoinSecret        = 16
	MaxJoinSecret        = 128
	MaxShortJoinKey      = 128
	MaxDiscoveryDomain   = 64
	MaxDiscoveryPayload  = 2048
	MaxHostname          = 253
	MaxClientVersion     = 32
	MaxNodeName          = 63
	MaxTag               = 63
	MaxTags              = 16
	MaxEndpoints         = 16
	MaxServices          = 256
	MaxNetmapPeers       = 10000
	MaxNetmapRelays      = 64
	MaxNetmapReassembly  = 32 << 20
	MaxNetmapParts       = 64
	MaxNetmapPartPayload = 700000
	MaxDeltaEntries      = MaxNetmapPeers
	MaxIngressEndpoints  = 256
	MaxIngressPerGateway = 64
	MaxIngressCIDRs      = 64
	MaxEventsPerBatch    = 500
	MaxAllowEntries      = 256
	MaxRoutesPerNode     = 256
	MaxRouteName         = 63
	MaxRouteTargets      = 64
	MaxRouteSources      = MaxNetmapPeers
	MaxRouteRouters      = 8
	MaxHostPattern       = 253
	MaxViaTarget         = 255
	MaxMultihopOffers    = 1024
	MaxMultihopShare     = 1000
	MaxNames             = 1024
	MaxNameTargets       = 8
	MaxUDPPayload        = 65507
	MaxUDPFlows          = 1024
	MaxRelayDatagram     = 1400
	MaxRelayPayload      = 1350
	MaxRelayTCPMessage   = MaxRelayDatagram
	MinTicketPayload     = 1
	MaxTicketPayload     = 512
	MaxPathMessage       = 1024
	MaxPathCandidates    = 16
	MaxDatagram          = 2048
	MaxLockGrant         = 512
	MaxLockMember        = 256
	MaxLockAdmissionKey  = 96
	GrantIDLen           = 16
	MaxRevokedGrants     = 4096
	MaxRevokedNodes      = 4096
	MaxPolicyFileBytes   = 1 << 20
	MaxPolicyRules       = 4096
	MaxPolicyTests       = 4096
	MaxSelectorsPerRule  = 64
	MaxPortsPerRule      = 64
	MaxRoutes            = 256
	MaxPolicyRouteSource = 64
	DefaultIngressMin    = 1024
	DefaultIngressMax    = 65535
	MaxMintTTLSecs       = 30 * 24 * 60 * 60
	MaxMintUses          = 1024
	MaxJSONDepth         = 32
	MaxSafeInt           = 1<<53 - 1
)

// MaxLockPolicyObject bounds the signed policy a map may carry.
const MaxLockPolicyObject = 1<<20 + 1024 + 4096*16 + 4096*32

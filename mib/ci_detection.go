package mib

import (
	"strings"
)

// CIFingerprint represents the characteristics used to identify a CI type
type CIFingerprint struct {
	OIDPatterns    []string            // OID patterns to check
	ValuePatterns  map[string][]string // OID to expected value patterns
	ExcludePatterns []string           // Patterns that exclude this CI type
	Priority       int                 // Higher priority means more specific match
}

// CIDetectionRules defines the rules for identifying different CI types
var CIDetectionRules = map[string]CIFingerprint{
	"Router": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
			".1.3.6.1.2.1.4.1.0",     // ipForwarding
			".1.3.6.1.2.1.4.21.1.1",  // ipRouteDest
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"router", "cisco", "juniper", "huawei", "fortinet", "mikrotik"},
			".1.3.6.1.2.1.4.1.0": {"1"}, // ipForwarding enabled
		},
		ExcludePatterns: []string{"switch", "hub", "bridge"},
		Priority:        90,
	},
	
	"Switch": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
			".1.3.6.1.2.1.17.1.1.0",  // dot1dBaseBridgeAddress
			".1.3.6.1.2.1.17.7.1.2.1", // dot1qVlanStaticName
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"switch", "catalyst", "nexus", "procurve", "extreme"},
		},
		ExcludePatterns: []string{"router", "firewall"},
		Priority:        85,
	},
	
	"Firewall": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
			".1.3.6.1.2.1.6.1.0",     // tcpInSegs
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"firewall", "palo alto", "checkpoint", "fortinet", "sophos"},
		},
		ExcludePatterns: []string{"router", "switch"},
		Priority:        80,
	},
	
	"Linux Server": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
			".1.3.6.1.2.1.25.2.3.1.3.1", // hrStorageDescr (Physical memory)
			".1.3.6.1.2.1.25.4.2.1.2",   // hrSWRunName
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"linux", "ubuntu", "centos", "redhat", "debian", "suse"},
			".1.3.6.1.2.1.25.2.3.1.3.1": {"Physical memory"},
		},
		ExcludePatterns: []string{"windows", "router", "switch"},
		Priority:        75,
	},
	
	"Windows Server": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
			".1.3.6.1.2.1.25.2.3.1.3.1", // hrStorageDescr
			".1.3.6.1.2.1.25.4.2.1.2",   // hrSWRunName
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"windows", "microsoft", "server"},
			".1.3.6.1.2.1.25.2.3.1.3.1": {"Physical memory"},
		},
		ExcludePatterns: []string{"linux", "router", "switch"},
		Priority:        70,
	},
	
	"Windows Client": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
			".1.3.6.1.2.1.25.2.3.1.3.1", // hrStorageDescr
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"windows", "microsoft", "workstation", "desktop", "laptop"},
		},
		ExcludePatterns: []string{"server", "linux", "router", "switch"},
		Priority:        65,
	},
	
	"Network Printer": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
			".1.3.6.1.2.1.43.1.1.1.1.1", // prtGeneralSerialNumber
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"printer", "hp", "canon", "epson", "brother", "xerox"},
		},
		ExcludePatterns: []string{"router", "switch", "server"},
		Priority:        60,
	},
	
	"Network Camera": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"camera", "ipcam", "dvr", "nvr", "hikvision", "dahua"},
		},
		ExcludePatterns: []string{"router", "switch", "server"},
		Priority:        55,
	},
	
	"Load Balancer": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",     // sysDescr
			".1.3.6.1.2.1.1.2.0",     // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"load balancer", "f5", "citrix", "netscaler", "haproxy"},
		},
		ExcludePatterns: []string{"router", "switch", "server"},
		Priority:        50,
	},
}

// DetectCIType analyzes OID values to determine the CI type
func DetectCIType(oidValues map[string]string) string {
	var bestMatch string
	var highestScore int
	
	for ciType, fingerprint := range CIDetectionRules {
		score := calculateCIScore(oidValues, fingerprint)
		if score > highestScore {
			highestScore = score
			bestMatch = ciType
		}
	}
	
	if highestScore > 0 {
		return bestMatch
	}
	
	return "Unknown Device"
}

// calculateCIScore calculates a score for how well a device matches a CI type
func calculateCIScore(oidValues map[string]string, fingerprint CIFingerprint) int {
	score := 0
	
	// Check OID patterns
	for _, oidPattern := range fingerprint.OIDPatterns {
		for oid, value := range oidValues {
			if strings.Contains(oid, oidPattern) || strings.Contains(oidPattern, oid) {
				// Check value patterns
				if patterns, exists := fingerprint.ValuePatterns[oidPattern]; exists {
					for _, pattern := range patterns {
						if strings.Contains(strings.ToLower(value), strings.ToLower(pattern)) {
							score += fingerprint.Priority
							break
						}
					}
				} else {
					// OID exists but no specific value pattern, give partial credit
					score += fingerprint.Priority / 2
				}
			}
		}
	}
	
	// Check exclude patterns
	for _, excludePattern := range fingerprint.ExcludePatterns {
		for _, value := range oidValues {
			if strings.Contains(strings.ToLower(value), strings.ToLower(excludePattern)) {
				score = 0 // Reset score if exclude pattern found
				break
			}
		}
	}
	
	return score
}

// GetCommonOIDs returns a comprehensive list of OIDs for device discovery
func GetCommonOIDs() []string {
	return []string{
		// System information
		".1.3.6.1.2.1.1.1.0",  // sysDescr
		".1.3.6.1.2.1.1.2.0",  // sysObjectID
		".1.3.6.1.2.1.1.3.0",  // sysUpTime
		".1.3.6.1.2.1.1.4.0",  // sysContact
		".1.3.6.1.2.1.1.5.0",  // sysName
		".1.3.6.1.2.1.1.6.0",  // sysLocation
		
		// Network interfaces
		".1.3.6.1.2.1.2.2.1.1",   // ifIndex
		".1.3.6.1.2.1.2.2.1.2",   // ifDescr
		".1.3.6.1.2.1.2.2.1.6",   // ifPhysAddress
		".1.3.6.1.2.1.2.2.1.8",   // ifOperStatus
		".1.3.6.1.2.1.2.2.1.10",  // ifInOctets
		".1.3.6.1.2.1.2.2.1.16",  // ifOutOctets
		
		// IP information
		".1.3.6.1.2.1.4.1.0",     // ipForwarding
		".1.3.6.1.2.1.4.20.1.1",  // ipAddrTable
		".1.3.6.1.2.1.4.21.1.1",  // ipRouteTable
		
		// TCP/UDP information
		".1.3.6.1.2.1.6.1.0",     // tcpInSegs
		".1.3.6.1.2.1.7.1.0",     // udpInDatagrams
		
		// Host resources
		".1.3.6.1.2.1.25.1.1.0",  // hrSystemUptime
		".1.3.6.1.2.1.25.2.3.1.1", // hrStorageIndex
		".1.3.6.1.2.1.25.2.3.1.3", // hrStorageDescr
		".1.3.6.1.2.1.25.2.3.1.5", // hrStorageSize
		".1.3.6.1.2.1.25.2.3.1.6", // hrStorageUsed
		".1.3.6.1.2.1.25.4.2.1.1", // hrSWRunIndex
		".1.3.6.1.2.1.25.4.2.1.2", // hrSWRunName
		".1.3.6.1.2.1.25.4.2.1.4", // hrSWRunPath
		".1.3.6.1.2.1.25.4.2.1.5", // hrSWRunParameters
		
		// Bridge/switch information
		".1.3.6.1.2.1.17.1.1.0",   // dot1dBaseBridgeAddress
		".1.3.6.1.2.1.17.7.1.2.1", // dot1qVlanStaticName
		
		// Printer information
		".1.3.6.1.2.1.43.1.1.1.1.1", // prtGeneralSerialNumber
		".1.3.6.1.2.1.43.1.1.1.2.1", // prtGeneralManufacturer
		".1.3.6.1.2.1.43.1.1.1.3.1", // prtGeneralModel
		
		// Cisco specific
		".1.3.6.1.4.1.9.1.516",      // ciscoProductID
		".1.3.6.1.4.1.9.1.1748",     // ciscoProductName
		
		// HP specific
		".1.3.6.1.4.1.11.2.3.7.11.1.0", // hpSwitchProductName
		
		// Juniper specific
		".1.3.6.1.4.1.2636.1.1.1.2.0",  // jnxBoxDescr
	}
}

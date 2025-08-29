package mib

import (
	"strings"
)

// EnterpriseCIFingerprint represents comprehensive characteristics for enterprise device identification
type EnterpriseCIFingerprint struct {
	OIDPatterns     []string            // OID patterns to check
	ValuePatterns   map[string][]string // OID to expected value patterns
	ExcludePatterns []string            // Patterns that exclude this CI type
	Priority        int                 // Higher priority means more specific match
	Vendor          string              // Specific vendor if applicable
	Category        string              // Device category
	SubCategory     string              // Device sub-category
}

// EnterpriseCIDetectionRules defines comprehensive rules for identifying enterprise CI types
var EnterpriseCIDetectionRules = map[string]EnterpriseCIFingerprint{
	// ===== NETWORK INFRASTRUCTURE =====

	"Cisco Router": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.9.1.1", // ciscoProductName
			".1.3.6.1.4.1.9.1.2", // ciscoProductVersion
			".1.3.6.1.2.1.4.1.0", // ipForwarding
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.9.1.1": {"router", "cisco", "ios", "nx-os", "ios-xe"},
			".1.3.6.1.2.1.4.1.0": {"1"}, // ipForwarding enabled
		},
		ExcludePatterns: []string{"switch", "hub", "bridge", "firewall"},
		Priority:        95,
		Vendor:          "cisco",
		Category:        "network",
		SubCategory:     "router",
	},

	"Cisco Switch": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.9.1.1",    // ciscoProductName
			".1.3.6.1.4.1.9.1.2",    // ciscoProductVersion
			".1.3.6.1.2.1.17.1.1.0", // dot1dBaseBridgeAddress
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.9.1.1": {"switch", "catalyst", "nexus", "2960", "3850", "9300", "9500"},
		},
		ExcludePatterns: []string{"router", "firewall"},
		Priority:        90,
		Vendor:          "cisco",
		Category:        "network",
		SubCategory:     "switch",
	},

	"Cisco Firewall": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.9.1.1", // ciscoProductName
			".1.3.6.1.4.1.9.1.2", // ciscoProductVersion
			".1.3.6.1.2.1.6.1.0", // tcpInSegs
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.9.1.1": {"asa", "firepower", "firewall", "pix"},
		},
		ExcludePatterns: []string{"router", "switch"},
		Priority:        85,
		Vendor:          "cisco",
		Category:        "security",
		SubCategory:     "firewall",
	},

	"Juniper Router": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.2636.3.1.2", // jnxBoxDescr
			".1.3.6.1.4.1.2636.3.1.3", // jnxBoxSerialNo
			".1.3.6.1.2.1.4.1.0",      // ipForwarding
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.2636.3.1.2": {"router", "juniper", "junos", "mx", "ptx"},
			".1.3.6.1.2.1.4.1.0":      {"1"}, // ipForwarding enabled
		},
		ExcludePatterns: []string{"switch", "firewall"},
		Priority:        90,
		Vendor:          "juniper",
		Category:        "network",
		SubCategory:     "router",
	},

	"Juniper Switch": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.2636.3.1.2", // jnxBoxDescr
			".1.3.6.1.4.1.2636.3.1.3", // jnxBoxSerialNo
			".1.3.6.1.2.1.17.1.1.0",   // dot1dBaseBridgeAddress
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.2636.3.1.2": {"switch", "juniper", "junos", "ex", "qfx"},
		},
		ExcludePatterns: []string{"router", "firewall"},
		Priority:        85,
		Vendor:          "juniper",
		Category:        "network",
		SubCategory:     "switch",
	},

	"HP Switch": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.11.2.14.11.1.2.1.1.1.1", // hpSwitchProductName
			".1.3.6.1.4.1.11.2.14.11.1.2.1.1.1.2", // hpSwitchProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.11.2.14.11.1.2.1.1.1.1": {"switch", "hp", "procurve", "comware"},
		},
		Priority:    80,
		Vendor:      "hp",
		Category:    "network",
		SubCategory: "switch",
	},

	"Dell Switch": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.674.10892.1.300.10.1.2.1", // dellProductName
			".1.3.6.1.4.1.674.10892.1.300.10.1.3.1", // dellProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.674.10892.1.300.10.1.2.1": {"switch", "dell", "powerconnect", "force10"},
		},
		Priority:    80,
		Vendor:      "dell",
		Category:    "network",
		SubCategory: "switch",
	},

	"Fortinet Firewall": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.12356.101.1.1001", // fortiGateProductName
			".1.3.6.1.4.1.12356.101.1.1002", // fortiGateProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.12356.101.1.1001": {"fortigate", "fortinet", "firewall"},
		},
		Priority:    90,
		Vendor:      "fortinet",
		Category:    "security",
		SubCategory: "firewall",
	},

	"Palo Alto Firewall": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.25461.1.1.1.1", // panProductName
			".1.3.6.1.4.1.25461.1.1.1.2", // panProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.25461.1.1.1.1": {"palo alto", "pan-os", "firewall"},
		},
		Priority:    90,
		Vendor:      "paloalto",
		Category:    "security",
		SubCategory: "firewall",
	},

	"Check Point Firewall": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.2620.1.1.1", // cpProductName
			".1.3.6.1.4.1.2620.1.1.2", // cpProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.2620.1.1.1": {"check point", "checkpoint", "firewall", "gaia"},
		},
		Priority:    90,
		Vendor:      "checkpoint",
		Category:    "security",
		SubCategory: "firewall",
	},

	"F5 Load Balancer": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.3375.2.1.1", // f5ProductName
			".1.3.6.1.4.1.3375.2.1.2", // f5ProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.3375.2.1.1": {"f5", "big-ip", "load balancer", "ltm"},
		},
		Priority:    90,
		Vendor:      "f5",
		Category:    "network",
		SubCategory: "load_balancer",
	},

	"MikroTik Router": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.14988.1.1.1.1", // mikrotikProductName
			".1.3.6.1.4.1.14988.1.1.1.2", // mikrotikProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.14988.1.1.1.1": {"mikrotik", "routeros", "router"},
		},
		Priority:    85,
		Vendor:      "mikrotik",
		Category:    "network",
		SubCategory: "router",
	},

	"Ubiquiti Device": {
		OIDPatterns: []string{
			".1.3.6.1.4.1.41112.1.1.1", // ubntProductName
			".1.3.6.1.4.1.41112.1.1.2", // ubntProductVersion
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.4.1.41112.1.1.1": {"ubiquiti", "unifi", "edgeos"},
		},
		Priority:    80,
		Vendor:      "ubiquiti",
		Category:    "network",
		SubCategory: "router",
	},

	// ===== SERVER INFRASTRUCTURE =====

	"Linux Server": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",        // sysDescr
			".1.3.6.1.2.1.1.2.0",        // sysObjectID
			".1.3.6.1.2.1.25.2.3.1.3.1", // hrStorageDescr (Physical memory)
			".1.3.6.1.2.1.25.4.2.1.2",   // hrSWRunName
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0":        {"linux", "ubuntu", "centos", "redhat", "debian", "suse", "rhel"},
			".1.3.6.1.2.1.25.2.3.1.3.1": {"Physical memory"},
		},
		ExcludePatterns: []string{"windows", "router", "switch", "firewall"},
		Priority:        75,
		Vendor:          "linux",
		Category:        "server",
		SubCategory:     "linux",
	},

	"Windows Server": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",        // sysDescr
			".1.3.6.1.2.1.1.2.0",        // sysObjectID
			".1.3.6.1.2.1.25.2.3.1.3.1", // hrStorageDescr
			".1.3.6.1.2.1.25.4.2.1.2",   // hrSWRunName
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0":        {"windows", "microsoft", "server", "windows server"},
			".1.3.6.1.2.1.25.2.3.1.3.1": {"Physical memory"},
		},
		ExcludePatterns: []string{"linux", "router", "switch", "firewall"},
		Priority:        70,
		Vendor:          "microsoft",
		Category:        "server",
		SubCategory:     "windows",
	},

	"Windows Client": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",        // sysDescr
			".1.3.6.1.2.1.1.2.0",        // sysObjectID
			".1.3.6.1.2.1.25.2.3.1.3.1", // hrStorageDescr
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"windows", "microsoft", "workstation", "desktop", "laptop", "windows 10", "windows 11"},
		},
		ExcludePatterns: []string{"server", "linux", "router", "switch"},
		Priority:        65,
		Vendor:          "microsoft",
		Category:        "client",
		SubCategory:     "windows",
	},

	"VMware ESXi": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",        // sysDescr
			".1.3.6.1.2.1.1.2.0",        // sysObjectID
			".1.3.6.1.2.1.25.2.3.1.3.1", // hrStorageDescr (Physical memory)
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0":        {"vmware", "esxi", "vsphere", "vmkernel"},
			".1.3.6.1.2.1.25.2.3.1.3.1": {"Physical memory"},
		},
		ExcludePatterns: []string{"windows", "linux", "router", "switch"},
		Priority:        85,
		Vendor:          "vmware",
		Category:        "virtualization",
		SubCategory:     "hypervisor",
	},

	"VMware vCenter": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"vmware", "vcenter", "vsphere", "vcsa"},
		},
		ExcludePatterns: []string{"esxi", "router", "switch"},
		Priority:        80,
		Vendor:          "vmware",
		Category:        "virtualization",
		SubCategory:     "management",
	},

	// ===== STORAGE INFRASTRUCTURE =====

	"Storage Array": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.25.2.3.1.3", // hrStorageTable
			".1.3.6.1.2.1.25.2.3.1.5", // hrStorageSize
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.25.2.3.1.3.1": {"Physical memory"},
		},
		ExcludePatterns: []string{"Physical memory", "Virtual memory", "router", "switch"},
		Priority:        80,
		Vendor:          "unknown",
		Category:        "storage",
		SubCategory:     "array",
	},

	"NAS Device": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0",      // sysDescr
			".1.3.6.1.2.1.25.2.3.1.3", // hrStorageTable
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"nas", "synology", "qnap", "netgear", "western digital"},
		},
		Priority:    75,
		Vendor:      "unknown",
		Category:    "storage",
		SubCategory: "nas",
	},

	// ===== SECURITY INFRASTRUCTURE =====

	"IDS/IPS": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"ids", "ips", "intrusion", "detection", "prevention", "snort", "suricata"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "security",
		SubCategory: "ids_ips",
	},

	"SIEM": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"siem", "splunk", "qradar", "arcsight", "logrhythm"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "security",
		SubCategory: "siem",
	},

	// ===== NETWORK ACCESS CONTROL =====

	"Network Access Controller": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"nac", "network access control", "cisco ise", "aruba clearpass"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "security",
		SubCategory: "nac",
	},

	// ===== WIRELESS INFRASTRUCTURE =====

	"Wireless Controller": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"wireless controller", "wlc", "cisco wlc", "aruba controller"},
		},
		Priority:    75,
		Vendor:      "unknown",
		Category:    "network",
		SubCategory: "wireless",
	},

	"Access Point": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"access point", "ap", "wireless ap", "cisco ap", "aruba ap"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "network",
		SubCategory: "wireless",
	},

	// ===== PRINTERS AND PERIPHERALS =====

	"Network Printer": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"printer", "hp printer", "canon printer", "epson printer", "brother printer"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "peripheral",
		SubCategory: "printer",
	},

	"UPS": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"ups", "uninterruptible power supply", "apc", "eaton", "tripp lite"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "peripheral",
		SubCategory: "ups",
	},

	// ===== CAMERAS AND SURVEILLANCE =====

	"Network Camera": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"camera", "ip camera", "surveillance", "hikvision", "dahua", "axis"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "peripheral",
		SubCategory: "camera",
	},

	// ===== INDUSTRIAL AND OT DEVICES =====

	"Industrial Device": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"plc", "scada", "industrial", "automation", "modbus", "profibus"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "industrial",
		SubCategory: "ot",
	},

	// ===== MEDICAL DEVICES =====

	"Medical Device": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"medical", "hospital", "patient", "monitor", "x-ray", "mri", "ct"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "medical",
		SubCategory: "device",
	},

	// ===== BUILDING AUTOMATION =====

	"Building Automation": {
		OIDPatterns: []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
		},
		ValuePatterns: map[string][]string{
			".1.3.6.1.2.1.1.1.0": {"building automation", "hvac", "lighting", "security", "bacnet", "lonworks"},
		},
		Priority:    70,
		Vendor:      "unknown",
		Category:    "building",
		SubCategory: "automation",
	},
}

// DetectEnterpriseCIType performs comprehensive CI type detection using enterprise rules
func DetectEnterpriseCIType(oidValues map[string]string) (string, int, map[string]interface{}) {
	var bestMatch string
	var bestScore int
	var bestMetadata map[string]interface{}

	for ciType, fingerprint := range EnterpriseCIDetectionRules {
		score := calculateEnterpriseCIScore(oidValues, fingerprint)

		if score > bestScore {
			bestScore = score
			bestMatch = ciType
			bestMetadata = map[string]interface{}{
				"vendor":      fingerprint.Vendor,
				"category":    fingerprint.Category,
				"subCategory": fingerprint.SubCategory,
				"confidence":  score,
			}
		}
	}

	return bestMatch, bestScore, bestMetadata
}

// calculateEnterpriseCIScore calculates a confidence score for CI type detection
func calculateEnterpriseCIScore(oidValues map[string]string, fingerprint EnterpriseCIFingerprint) int {
	score := 0

	// Check OID patterns
	for _, oidPattern := range fingerprint.OIDPatterns {
		if hasOIDPattern(oidValues, oidPattern) {
			score += 20
		}
	}

	// Check value patterns
	for oid, expectedValues := range fingerprint.ValuePatterns {
		if value, exists := oidValues[oid]; exists {
			if matchesValuePattern(value, expectedValues) {
				score += 25
			}
		}
	}

	// Check exclusions
	for _, excludePattern := range fingerprint.ExcludePatterns {
		for _, value := range oidValues {
			if strings.Contains(strings.ToLower(value), strings.ToLower(excludePattern)) {
				score -= 50 // Heavy penalty for exclusions
			}
		}
	}

	// Apply priority multiplier
	score = score * (fingerprint.Priority / 100)

	return score
}

// hasOIDPattern checks if any OID in the values matches the pattern
func hasOIDPattern(oidValues map[string]string, pattern string) bool {
	for oid := range oidValues {
		if strings.HasPrefix(oid, pattern) {
			return true
		}
	}
	return false
}

// matchesValuePattern checks if a value matches any of the expected patterns
func matchesValuePattern(value string, patterns []string) bool {
	valueLower := strings.ToLower(value)
	for _, pattern := range patterns {
		if strings.Contains(valueLower, strings.ToLower(pattern)) {
			return true
		}
	}
	return false
}

package models

import "time"

// DeviceConfig represents the configuration for an SNMP device.
type DeviceConfig struct {
	IP          string `yaml:"ip" json:"ip"`
	Community   string `yaml:"community" json:"community"`
	Port        uint16 `yaml:"port" json:"port"`
	Timeout     int    `yaml:"timeout_seconds" json:"timeout_seconds"`
	SNMPVersion string `yaml:"snmp_version" json:"snmp_version"`
	Version     string `yaml:"version" json:"version"` // SNMP version (v1, v2c)
	Retries     int    `yaml:"retries" json:"retries"` // Number of retries
}

// DeviceInfo holds the collected information about an SNMP device.
type DeviceInfo struct {
	CiType      string            `yaml:"ci_type" json:"ci_type"`
	DeviceIP    string            `yaml:"device_ip" json:"device_ip"`
	OIDValues   map[string]string `yaml:"oid_values" json:"oid_values"`
	SysDescr    string            `yaml:"sys_descr" json:"sys_descr"`
	SysName     string            `yaml:"sys_name" json:"sys_name"`
	SysObjectID string            `yaml:"sys_object_id" json:"sys_object_id"`
	SysUpTime   string            `yaml:"sys_uptime" json:"sys_uptime"`
	SysContact  string            `yaml:"sys_contact" json:"sys_contact"`
	SysLocation string            `yaml:"sys_location" json:"sys_location"`
	Interfaces  []InterfaceInfo   `yaml:"interfaces" json:"interfaces"`
	IPAddresses []string          `yaml:"ip_addresses" json:"ip_addresses"`
	Timestamp   string            `yaml:"timestamp" json:"timestamp"`

	// Extended device information
	DeviceType      string            `yaml:"device_type" json:"device_type"`
	Manufacturer    string            `yaml:"manufacturer" json:"manufacturer"`
	Model           string            `yaml:"model" json:"model"`
	SerialNumber    string            `yaml:"serial_number" json:"serial_number"`
	FirmwareVersion string            `yaml:"firmware_version" json:"firmware_version"`
	HardwareInfo    map[string]string `yaml:"hardware_info" json:"hardware_info"`
	NetworkInfo     map[string]string `yaml:"network_info" json:"network_info"`
	StorageInfo     map[string]string `yaml:"storage_info" json:"storage_info"`
	ProcessInfo     map[string]string `yaml:"process_info" json:"process_info"`
}

// InterfaceInfo holds information about a device interface.
type InterfaceInfo struct {
	Index       int      `yaml:"index" json:"index"`
	Description string   `yaml:"description" json:"description"`
	Type        string   `yaml:"type" json:"type"`
	MACAddress  string   `yaml:"mac_address" json:"mac_address"`
	MTU         int      `yaml:"mtu" json:"mtu"`
	OperStatus  string   `yaml:"oper_status" json:"oper_status"`
	AdminStatus string   `yaml:"admin_status" json:"admin_status"`
	Speed       string   `yaml:"speed" json:"speed"`
	Duplex      string   `yaml:"duplex" json:"duplex"`
	VLAN        string   `yaml:"vlan" json:"vlan"`
	IPAddresses []string `yaml:"ip_addresses" json:"ip_addresses"`
}

// MIBFileInfo holds metadata about an MIB file in the cache.
type MIBFileInfo struct {
	Path         string    `yaml:"path" json:"path"`
	LastModified time.Time `yaml:"last_modified" json:"last_modified"`
	Hash         string    `yaml:"hash" json:"hash"`
}

// MIBCache represents the cached MIB data.
type MIBCache struct {
	LastUpdated time.Time              `yaml:"last_updated" json:"last_updated"`
	FileInfo    map[string]MIBFileInfo `yaml:"file_info" json:"file_info"`
	OIDDatabase map[string]string      `yaml:"oid_database" json:"oid_database"`
}

// OIDMapping represents a comprehensive OID to field mapping
type OIDMapping struct {
	OID         string `yaml:"oid" json:"oid"`
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description" json:"description"`
	Category    string `yaml:"category" json:"category"`
	Field       string `yaml:"field" json:"field"`
	DataType    string `yaml:"data_type" json:"data_type"`
	Unit        string `yaml:"unit" json:"unit"`
	Critical    bool   `yaml:"critical" json:"critical"`
}

// CIType represents a Configuration Item type with its characteristics
type CIType struct {
	Name            string   `yaml:"name" json:"name"`
	Description     string   `yaml:"description" json:"description"`
	Priority        int      `yaml:"priority" json:"priority"`
	Categories      []string `yaml:"categories" json:"categories"`
	OIDPatterns     []string `yaml:"oid_patterns" json:"oid_patterns"`
	Keywords        []string `yaml:"keywords" json:"keywords"`
	ExcludeKeywords []string `yaml:"exclude_keywords" json:"exclude_keywords"`
}

// OIDDatabase represents the comprehensive OID mapping database
type OIDDatabase struct {
	Mappings   map[string]OIDMapping `yaml:"mappings" json:"mappings"`
	CITypes    map[string]CIType     `yaml:"ci_types" json:"ci_types"`
	Categories map[string][]string   `yaml:"categories" json:"categories"`
}

// NetworkDevice represents network-specific device information
type NetworkDevice struct {
	DeviceInfo
	RoutingTable []RouteEntry      `yaml:"routing_table" json:"routing_table"`
	ARPTable     []ARPEntry        `yaml:"arp_table" json:"arp_table"`
	VLANs        []VLANInfo        `yaml:"vlans" json:"vlans"`
	BGPInfo      map[string]string `yaml:"bgp_info" json:"bgp_info"`
	OSPFInfo     map[string]string `yaml:"ospf_info" json:"ospf_info"`
	QoSInfo      map[string]string `yaml:"qos_info" json:"qos_info"`
}

// RouteEntry represents a routing table entry
type RouteEntry struct {
	Destination string `yaml:"destination" json:"destination"`
	NextHop     string `yaml:"next_hop" json:"next_hop"`
	Interface   string `yaml:"interface" json:"interface"`
	Protocol    string `yaml:"protocol" json:"protocol"`
	Metric      int    `yaml:"metric" json:"metric"`
}

// ARPEntry represents an ARP table entry
type ARPEntry struct {
	IPAddress  string `yaml:"ip_address" json:"ip_address"`
	MACAddress string `yaml:"mac_address" json:"mac_address"`
	Interface  string `yaml:"interface" json:"interface"`
	Type       string `yaml:"type" json:"type"`
}

// VLANInfo represents VLAN information
type VLANInfo struct {
	VLANID int    `yaml:"vlan_id" json:"vlan_id"`
	Name   string `yaml:"name" json:"name"`
	Status string `yaml:"status" json:"status"`
	Ports  []int  `yaml:"ports" json:"ports"`
}

// ServerDevice represents server-specific device information
type ServerDevice struct {
	DeviceInfo
	CPUInfo     map[string]string `yaml:"cpu_info" json:"cpu_info"`
	MemoryInfo  map[string]string `yaml:"memory_info" json:"memory_info"`
	DiskInfo    map[string]string `yaml:"disk_info" json:"disk_info"`
	ProcessList []ProcessInfo     `yaml:"process_list" json:"process_list"`
	ServiceList []ServiceInfo     `yaml:"service_list" json:"service_list"`
	UserList    []UserInfo        `yaml:"user_list" json:"user_list"`
}

// ProcessInfo represents process information
type ProcessInfo struct {
	PID         int    `yaml:"pid" json:"pid"`
	Name        string `yaml:"name" json:"name"`
	Status      string `yaml:"status" json:"status"`
	CPUUsage    string `yaml:"cpu_usage" json:"cpu_usage"`
	MemoryUsage string `yaml:"memory_usage" json:"memory_usage"`
}

// ServiceInfo represents service information
type ServiceInfo struct {
	Name        string `yaml:"name" json:"name"`
	Status      string `yaml:"status" json:"status"`
	Port        int    `yaml:"port" json:"port"`
	Protocol    string `yaml:"protocol" json:"protocol"`
	Description string `yaml:"description" json:"description"`
}

// UserInfo represents user information
type UserInfo struct {
	Username string `yaml:"username" json:"username"`
	UID      int    `yaml:"uid" json:"uid"`
	GID      int    `yaml:"gid" json:"gid"`
	Home     string `yaml:"home" json:"home"`
	Shell    string `yaml:"shell" json:"shell"`
}

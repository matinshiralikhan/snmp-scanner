package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/matinshiralikhan/snmp-scanner/errors"
	"github.com/matinshiralikhan/snmp-scanner/models"
	"gopkg.in/yaml.v3"
)

// Config represents the comprehensive configuration for the SNMP scanner.
type Config struct {
	Scanner     ScannerConfig         `yaml:"scanner"`
	Devices     []models.DeviceConfig `yaml:"devices"`
	Communities []CommunityConfig     `yaml:"communities"`
	OIDGroups   map[string]OIDGroup   `yaml:"oid_groups"`
	CIDetection CIDetectionConfig     `yaml:"ci_detection"`
	Output      OutputConfig          `yaml:"output"`
	Logging     LoggingConfig         `yaml:"logging"`
	Performance PerformanceConfig     `yaml:"performance"`
	Security    SecurityConfig        `yaml:"security"`
	Monitoring  MonitoringConfig      `yaml:"monitoring"`
}

// ScannerConfig represents scanner-specific configuration.
type ScannerConfig struct {
	MaxWorkers           int    `yaml:"max_workers"`
	MaxDeviceWorkers     int    `yaml:"max_device_workers"`
	EnableDebug          bool   `yaml:"enable_debug"`
	ScanTimeout          int    `yaml:"scan_timeout"`
	OutputFormat         string `yaml:"output_format"`
	OutputPath           string `yaml:"output_path"`
	LogPath              string `yaml:"log_path"`
	ConnectionTimeout    int    `yaml:"connection_timeout"`
	RetryCount           int    `yaml:"retry_count"`
	RetryDelay           int    `yaml:"retry_delay"`
	BulkWalkSize         int    `yaml:"bulk_walk_size"`
	MIBDirectory         string `yaml:"mib_directory"`
	MIBCachePath         string `yaml:"mib_cache_path"`
	EnableMIBTranslation bool   `yaml:"enable_mib_translation"`
	EnableOIDDatabase    bool   `yaml:"enable_oid_database"`
	OIDDatabasePath      string `yaml:"oid_database_path"`
}

// CommunityConfig represents SNMP community configuration.
type CommunityConfig struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	Networks    []string `yaml:"networks"`
}

// OIDGroup represents a group of OIDs for scanning.
type OIDGroup struct {
	Name        string   `yaml:"name"`
	Description string   `yaml:"description"`
	OIDs        []string `yaml:"oids"`
	Critical    bool     `yaml:"critical"`
}

// CIDetectionConfig represents CI type detection configuration.
type CIDetectionConfig struct {
	EnableAutoDetection      bool           `yaml:"enable_auto_detection"`
	ConfidenceThreshold      int            `yaml:"confidence_threshold"`
	EnableKeywordMatching    bool           `yaml:"enable_keyword_matching"`
	EnableOIDPatternMatching bool           `yaml:"enable_oid_pattern_matching"`
	EnableVendorDetection    bool           `yaml:"enable_vendor_detection"`
	PriorityRules            []PriorityRule `yaml:"priority_rules"`
}

// PriorityRule represents a CI type detection rule.
type PriorityRule struct {
	Rule       string      `yaml:"rule"`
	Conditions []Condition `yaml:"conditions"`
	Priority   int         `yaml:"priority"`
}

// Condition represents a detection condition.
type Condition struct {
	OID         string   `yaml:"oid,omitempty"`
	Value       string   `yaml:"value,omitempty"`
	Exists      bool     `yaml:"exists,omitempty"`
	Description string   `yaml:"description"`
	Keywords    []string `yaml:"keywords,omitempty"`
}

// OutputConfig represents output configuration.
type OutputConfig struct {
	File       FileOutputConfig       `yaml:"file"`
	Console    ConsoleOutputConfig    `yaml:"console"`
	Structured StructuredOutputConfig `yaml:"structured"`
	Export     ExportConfig           `yaml:"export"`
}

// FileOutputConfig represents file output configuration.
type FileOutputConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Path             string `yaml:"path"`
	Format           string `yaml:"format"`
	IncludeTimestamp bool   `yaml:"include_timestamp"`
	IncludeMetadata  bool   `yaml:"include_metadata"`
}

// ConsoleOutputConfig represents console output configuration.
type ConsoleOutputConfig struct {
	Enabled      bool `yaml:"enabled"`
	Verbose      bool `yaml:"verbose"`
	ShowProgress bool `yaml:"show_progress"`
	ShowSummary  bool `yaml:"show_summary"`
}

// StructuredOutputConfig represents structured output configuration.
type StructuredOutputConfig struct {
	Enabled                   bool `yaml:"enabled"`
	IncludeOIDMappings        bool `yaml:"include_oid_mappings"`
	IncludeCITypeInfo         bool `yaml:"include_ci_type_info"`
	IncludePerformanceMetrics bool `yaml:"include_performance_metrics"`
	IncludeSecurityInfo       bool `yaml:"include_security_info"`
}

// ExportConfig represents export configuration.
type ExportConfig struct {
	CSV  CSVExportConfig  `yaml:"csv"`
	JSON JSONExportConfig `yaml:"json"`
	YAML YAMLExportConfig `yaml:"yaml"`
}

// CSVExportConfig represents CSV export configuration.
type CSVExportConfig struct {
	Enabled        bool   `yaml:"enabled"`
	Path           string `yaml:"path"`
	IncludeHeaders bool   `yaml:"include_headers"`
}

// JSONExportConfig represents JSON export configuration.
type JSONExportConfig struct {
	Enabled     bool   `yaml:"enabled"`
	Path        string `yaml:"path"`
	PrettyPrint bool   `yaml:"pretty_print"`
}

// YAMLExportConfig represents YAML export configuration.
type YAMLExportConfig struct {
	Enabled         bool   `yaml:"enabled"`
	Path            string `yaml:"path"`
	IncludeComments bool   `yaml:"include_comments"`
}

// LoggingConfig represents logging configuration.
type LoggingConfig struct {
	Level       string               `yaml:"level"`
	Format      string               `yaml:"format"`
	Output      string               `yaml:"output"`
	File        FileLogConfig        `yaml:"file"`
	Console     ConsoleLogConfig     `yaml:"console"`
	Performance PerformanceLogConfig `yaml:"performance"`
}

// FileLogConfig represents file logging configuration.
type FileLogConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Path     string `yaml:"path"`
	MaxSize  string `yaml:"max_size"`
	MaxFiles int    `yaml:"max_files"`
	Compress bool   `yaml:"compress"`
}

// ConsoleLogConfig represents console logging configuration.
type ConsoleLogConfig struct {
	Enabled bool `yaml:"enabled"`
	Colors  bool `yaml:"colors"`
}

// PerformanceLogConfig represents performance logging configuration.
type PerformanceLogConfig struct {
	Enabled            bool `yaml:"enabled"`
	LogSlowQueries     bool `yaml:"log_slow_queries"`
	SlowQueryThreshold int  `yaml:"slow_query_threshold"`
	LogMemoryUsage     bool `yaml:"log_memory_usage"`
	LogCPUUsage        bool `yaml:"log_cpu_usage"`
}

// PerformanceConfig represents performance tuning configuration.
type PerformanceConfig struct {
	ConnectionPool ConnectionPoolConfig `yaml:"connection_pool"`
	SNMP           SNMPConfig           `yaml:"snmp"`
	Memory         MemoryConfig         `yaml:"memory"`
	Concurrency    ConcurrencyConfig    `yaml:"concurrency"`
	Caching        CachingConfig        `yaml:"caching"`
}

// ConnectionPoolConfig represents connection pool configuration.
type ConnectionPoolConfig struct {
	MaxConnections     int `yaml:"max_connections"`
	MaxIdleConnections int `yaml:"max_idle_connections"`
	ConnectionLifetime int `yaml:"connection_lifetime"`
}

// SNMPConfig represents SNMP optimization configuration.
type SNMPConfig struct {
	UseBulkWalk       bool    `yaml:"use_bulk_walk"`
	BulkWalkSize      int     `yaml:"bulk_walk_size"`
	MaxRepetitions    int     `yaml:"max_repetitions"`
	TimeoutMultiplier float64 `yaml:"timeout_multiplier"`
}

// MemoryConfig represents memory management configuration.
type MemoryConfig struct {
	EnableGC       bool   `yaml:"enable_gc"`
	GCInterval     int    `yaml:"gc_interval"`
	MaxMemoryUsage string `yaml:"max_memory_usage"`
}

// ConcurrencyConfig represents concurrency configuration.
type ConcurrencyConfig struct {
	MaxGoroutines    int `yaml:"max_goroutines"`
	MaxDeviceWorkers int `yaml:"max_device_workers"`
	WorkerQueueSize  int `yaml:"worker_queue_size"`
}

// CachingConfig represents caching configuration.
type CachingConfig struct {
	EnableMIBCache bool `yaml:"enable_mib_cache"`
	MIBCacheTTL    int  `yaml:"mib_cache_ttl"`
	EnableOIDCache bool `yaml:"enable_oid_cache"`
	OIDCacheTTL    int  `yaml:"oid_cache_ttl"`
}

// SecurityConfig represents security configuration.
type SecurityConfig struct {
	SNMP    SNMPSecurityConfig    `yaml:"snmp"`
	Network NetworkSecurityConfig `yaml:"network"`
	Access  AccessControlConfig   `yaml:"access"`
}

// SNMPSecurityConfig represents SNMP security configuration.
type SNMPSecurityConfig struct {
	EnableV3      bool `yaml:"enable_v3"`
	EnableAuth    bool `yaml:"enable_auth"`
	EnablePrivacy bool `yaml:"enable_privacy"`
}

// NetworkSecurityConfig represents network security configuration.
type NetworkSecurityConfig struct {
	AllowPrivateIPs bool `yaml:"allow_private_ips"`
	AllowLoopback   bool `yaml:"allow_loopback"`
	MaxScanDuration int  `yaml:"max_scan_duration"`
}

// AccessControlConfig represents access control configuration.
type AccessControlConfig struct {
	RequireAuthentication bool     `yaml:"require_authentication"`
	AllowedNetworks       []string `yaml:"allowed_networks"`
	BlockedNetworks       []string `yaml:"blocked_networks"`
}

// MonitoringConfig represents monitoring configuration.
type MonitoringConfig struct {
	HealthChecks HealthCheckConfig `yaml:"health_checks"`
	Metrics      MetricsConfig     `yaml:"metrics"`
	Alerting     AlertingConfig    `yaml:"alerting"`
}

// HealthCheckConfig represents health check configuration.
type HealthCheckConfig struct {
	Enabled  bool `yaml:"enabled"`
	Interval int  `yaml:"interval"`
	Timeout  int  `yaml:"timeout"`
}

// MetricsConfig represents metrics collection configuration.
type MetricsConfig struct {
	Enabled            bool `yaml:"enabled"`
	CollectPerformance bool `yaml:"collect_performance"`
	CollectErrors      bool `yaml:"collect_errors"`
	CollectTiming      bool `yaml:"collect_timing"`
}

// AlertingConfig represents alerting configuration.
type AlertingConfig struct {
	Enabled        bool    `yaml:"enabled"`
	MaxScanTime    int     `yaml:"max_scan_time"`
	MaxErrorRate   float64 `yaml:"max_error_rate"`
	MaxMemoryUsage float64 `yaml:"max_memory_usage"`
}

// LoadConfig loads the configuration from a YAML file.
func LoadConfig(configPath string) (*Config, error) {
	// Check if config file exists
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return nil, &errors.SNMPError{
			Code:    errors.ErrConfigFileNotFound,
			Message: fmt.Sprintf("Configuration file not found: %s", configPath),
		}
	}

	// Read config file
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, &errors.SNMPError{
			Code:    errors.ErrConfigFileReadError,
			Message: fmt.Sprintf("Failed to read configuration file: %v", err),
		}
	}

	// Parse YAML
	var config Config
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, &errors.SNMPError{
			Code:    errors.ErrConfigParseError,
			Message: fmt.Sprintf("Failed to parse configuration file: %v", err),
		}
	}

	// Set defaults and validate
	if err := config.setDefaults(); err != nil {
		return nil, err
	}

	if err := config.validate(); err != nil {
		return nil, err
	}

	return &config, nil
}

// setDefaults sets default values for configuration fields.
func (c *Config) setDefaults() error {
	// Scanner defaults
	if c.Scanner.MaxWorkers <= 0 {
		c.Scanner.MaxWorkers = 10
	}
	if c.Scanner.MaxDeviceWorkers <= 0 {
		c.Scanner.MaxDeviceWorkers = 5
	}
	if c.Scanner.ScanTimeout <= 0 {
		c.Scanner.ScanTimeout = 30
	}
	if c.Scanner.ConnectionTimeout <= 0 {
		c.Scanner.ConnectionTimeout = 5
	}
	if c.Scanner.RetryCount <= 0 {
		c.Scanner.RetryCount = 3
	}
	if c.Scanner.RetryDelay <= 0 {
		c.Scanner.RetryDelay = 1
	}
	if c.Scanner.BulkWalkSize <= 0 {
		c.Scanner.BulkWalkSize = 10
	}
	if c.Scanner.OutputFormat == "" {
		c.Scanner.OutputFormat = "yaml"
	}
	if c.Scanner.OutputPath == "" {
		c.Scanner.OutputPath = "scan_results.yaml"
	}
	if c.Scanner.LogPath == "" {
		c.Scanner.LogPath = "scanner.log"
	}
	if c.Scanner.MIBDirectory == "" {
		c.Scanner.MIBDirectory = "./mibs"
	}
	if c.Scanner.MIBCachePath == "" {
		c.Scanner.MIBCachePath = "mib_cache.yaml"
	}
	if c.Scanner.OIDDatabasePath == "" {
		c.Scanner.OIDDatabasePath = "./mib/oid_database.yaml"
	}

	// Performance defaults
	if c.Performance.ConnectionPool.MaxConnections <= 0 {
		c.Performance.ConnectionPool.MaxConnections = 100
	}
	if c.Performance.ConnectionPool.MaxIdleConnections <= 0 {
		c.Performance.ConnectionPool.MaxIdleConnections = 10
	}
	if c.Performance.ConnectionPool.ConnectionLifetime <= 0 {
		c.Performance.ConnectionPool.ConnectionLifetime = 300
	}
	if c.Performance.SNMP.BulkWalkSize <= 0 {
		c.Performance.SNMP.BulkWalkSize = 10
	}
	if c.Performance.SNMP.MaxRepetitions <= 0 {
		c.Performance.SNMP.MaxRepetitions = 10
	}
	if c.Performance.SNMP.TimeoutMultiplier <= 0 {
		c.Performance.SNMP.TimeoutMultiplier = 1.5
	}
	if c.Performance.Concurrency.MaxGoroutines <= 0 {
		c.Performance.Concurrency.MaxGoroutines = 100
	}
	if c.Performance.Concurrency.MaxDeviceWorkers <= 0 {
		c.Performance.Concurrency.MaxDeviceWorkers = 5
	}
	if c.Performance.Concurrency.WorkerQueueSize <= 0 {
		c.Performance.Concurrency.WorkerQueueSize = 1000
	}

	// Logging defaults
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Format == "" {
		c.Logging.Format = "text"
	}
	if c.Logging.Output == "" {
		c.Logging.Output = "file"
	}

	// Monitoring defaults
	if c.Monitoring.HealthChecks.Interval <= 0 {
		c.Monitoring.HealthChecks.Interval = 60
	}
	if c.Monitoring.HealthChecks.Timeout <= 0 {
		c.Monitoring.HealthChecks.Timeout = 10
	}

	return nil
}

// validate validates the configuration.
func (c *Config) validate() error {
	// Validate MIB directory
	if c.Scanner.MIBDirectory != "" {
		if _, err := os.Stat(c.Scanner.MIBDirectory); os.IsNotExist(err) {
			return &errors.SNMPError{
				Code:    errors.ErrMIBDirectoryNotFound,
				Message: fmt.Sprintf("MIB directory not found: %s", c.Scanner.MIBDirectory),
			}
		}
	}

	// Validate devices
	if len(c.Devices) == 0 {
		return &errors.SNMPError{
			Code:    errors.ErrNoDevicesConfigured,
			Message: "No devices configured for scanning",
		}
	}

	for i, device := range c.Devices {
		if err := validateDevice(device, i); err != nil {
			return err
		}
	}

	// Validate OID groups
	for name, group := range c.OIDGroups {
		if err := validateOIDGroup(name, group); err != nil {
			return err
		}
	}

	return nil
}

// validateDevice validates a single device configuration.
func validateDevice(device models.DeviceConfig, index int) error {
	if device.IP == "" {
		return &errors.SNMPError{
			Code:    errors.ErrInvalidDeviceConfig,
			Message: fmt.Sprintf("Device %d: IP address is required", index),
		}
	}

	if device.Community == "" {
		return &errors.SNMPError{
			Code:    errors.ErrInvalidDeviceConfig,
			Message: fmt.Sprintf("Device %d: Community string is required", index),
		}
	}

	if device.Port == 0 {
		device.Port = 161
	}

	if device.Timeout <= 0 {
		device.Timeout = 5
	}

	if device.SNMPVersion == "" {
		device.SNMPVersion = "2c"
	}

	// Validate SNMP version
	switch device.SNMPVersion {
	case "1", "2c":
		// Valid versions
	default:
		return &errors.SNMPError{
			Code:    errors.ErrInvalidSNMPVersion,
			Message: fmt.Sprintf("Device %d: Invalid SNMP version: %s", index, device.SNMPVersion),
		}
	}

	return nil
}

// validateOIDGroup validates an OID group configuration.
func validateOIDGroup(name string, group OIDGroup) error {
	if group.Name == "" {
		return &errors.SNMPError{
			Code:    errors.ErrInvalidOIDGroup,
			Message: fmt.Sprintf("OID group '%s': Name is required", name),
		}
	}

	if len(group.OIDs) == 0 {
		return &errors.SNMPError{
			Code:    errors.ErrInvalidOIDGroup,
			Message: fmt.Sprintf("OID group '%s': At least one OID is required", name),
		}
	}

	// Validate OID format
	for i, oid := range group.OIDs {
		if !isValidOID(oid) {
			return &errors.SNMPError{
				Code:    errors.ErrInvalidOID,
				Message: fmt.Sprintf("OID group '%s': Invalid OID at index %d: %s", name, i, oid),
			}
		}
	}

	return nil
}

// isValidOID checks if an OID string is valid.
func isValidOID(oid string) bool {
	if oid == "" || !strings.HasPrefix(oid, ".") {
		return false
	}

	// Basic validation - should contain only digits and dots
	for _, char := range oid[1:] {
		if char != '.' && (char < '0' || char > '9') {
			return false
		}
	}

	return true
}

// GetDeviceByIP returns a device configuration by IP address.
func (c *Config) GetDeviceByIP(ip string) (*models.DeviceConfig, error) {
	for _, device := range c.Devices {
		if device.IP == ip {
			return &device, nil
		}
	}
	return nil, &errors.SNMPError{
		Code:    errors.ErrDeviceNotFound,
		Message: fmt.Sprintf("Device not found: %s", ip),
	}
}

// GetOIDGroup returns an OID group by name.
func (c *Config) GetOIDGroup(name string) (*OIDGroup, error) {
	if group, exists := c.OIDGroups[name]; exists {
		return &group, nil
	}
	return nil, &errors.SNMPError{
		Code:    errors.ErrOIDGroupNotFound,
		Message: fmt.Sprintf("OID group not found: %s", name),
	}
}

// GetCriticalOIDs returns all critical OIDs from all groups.
func (c *Config) GetCriticalOIDs() []string {
	var criticalOIDs []string

	for _, group := range c.OIDGroups {
		if group.Critical {
			criticalOIDs = append(criticalOIDs, group.OIDs...)
		}
	}

	return criticalOIDs
}

// GetOIDGroupsByCategory returns OID groups by category.
func (c *Config) GetOIDGroupsByCategory(category string) []*OIDGroup {
	var groups []*OIDGroup

	for _, group := range c.OIDGroups {
		// Check if group name contains category
		if strings.Contains(strings.ToLower(group.Name), strings.ToLower(category)) {
			groups = append(groups, &group)
		}
	}

	return groups
}

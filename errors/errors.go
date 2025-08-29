package errors

import (
	"fmt"
)

// SNMPError represents a custom error with additional details.
type SNMPError struct {
	Code     int    // Error code for categorization
	Message  string // Error message
	DeviceIP string // Affected device IP (if applicable)
	Context  string // Additional context (e.g., "MIB parsing", "SNMP connection")
}

// Error implements the error interface.
func (e *SNMPError) Error() string {
	if e.DeviceIP != "" {
		return fmt.Sprintf("SNMP error [%d] for %s (%s): %s", e.Code, e.DeviceIP, e.Context, e.Message)
	}
	return fmt.Sprintf("SNMP error [%d] (%s): %s", e.Code, e.Context, e.Message)
}

// Error codes
const (
	ErrCodeConfig     = 100 // Configuration-related errors
	ErrCodeFile       = 200 // File-related errors
	ErrCodeMIB        = 300 // MIB parsing errors
	ErrCodeConnection = 400 // Network connection errors
	ErrCodeSNMP       = 500 // SNMP protocol errors
	ErrCodeProcessing = 600 // Data processing errors
	ErrCodeOutput     = 700 // Output writing errors
)

// Specific error constants
const (
	ErrConfigFileNotFound   = 101 // Configuration file not found
	ErrConfigFileReadError  = 102 // Failed to read configuration file
	ErrConfigParseError     = 103 // Failed to parse configuration file
	ErrMIBDirectoryNotFound = 301 // MIB directory not found
	ErrNoDevicesConfigured  = 401 // No devices configured for scanning
	ErrInvalidDeviceConfig  = 402 // Invalid device configuration
	ErrInvalidSNMPVersion   = 403 // Invalid SNMP version
	ErrInvalidOIDGroup      = 404 // Invalid OID group configuration
	ErrInvalidOID           = 405 // Invalid OID format
	ErrDeviceNotFound       = 406 // Device not found
	ErrOIDGroupNotFound     = 407 // OID group not found
	ErrConnectionFailed     = 501 // Failed to connect to SNMP device
	ErrWalkFailed           = 502 // Failed to walk SNMP OID tree
)

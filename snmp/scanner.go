package snmp

import (
	"fmt"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
	"github.com/matinshiralikhan/snmp-scanner/errors"
	"github.com/matinshiralikhan/snmp-scanner/logging"
	"github.com/matinshiralikhan/snmp-scanner/models"
)

// Scanner represents an SNMP scanner instance
type Scanner struct {
	Logger *logging.Logger
}

// NewScanner creates a new SNMP scanner instance
func NewScanner(logger *logging.Logger) *Scanner {
	return &Scanner{
		Logger: logger,
	}
}

// getSNMPVersion converts version string to gosnmp version constant
func (s *Scanner) getSNMPVersion(version string) gosnmp.SnmpVersion {
	switch version {
	case "1":
		return gosnmp.Version1
	case "2c":
		return gosnmp.Version2c
	default:
		return gosnmp.Version2c // Default to v2c
	}
}

// ScanDevice scans an SNMP device and returns all available information.
func ScanDevice(logger *logging.Logger, device models.DeviceConfig, defaultOIDs []string) (*models.DeviceInfo, error) {
	logger.Info(fmt.Sprintf("Starting scan for device %s (SNMP version: %s)", device.IP, device.SNMPVersion))

	params := &gosnmp.GoSNMP{
		Target:  device.IP,
		Port:    device.Port,
		Timeout: time.Duration(device.Timeout) * time.Second,
	}

	switch device.SNMPVersion {
	case "1":
		params.Version = gosnmp.Version1
		params.Community = device.Community
	case "2c":
		params.Version = gosnmp.Version2c
		params.Community = device.Community
	default:
		return nil, &errors.SNMPError{
			Code:    errors.ErrInvalidSNMPVersion,
			Message: fmt.Sprintf("unsupported SNMP version: %s", device.SNMPVersion),
			Context: "SNMP version validation",
		}
	}

	// Connect to the device
	err := params.Connect()
	if err != nil {
		logger.Error(fmt.Sprintf("Failed to connect to device %s: %v", device.IP, err))
		return nil, &errors.SNMPError{
			Code:     errors.ErrCodeConnection,
			Message:  fmt.Sprintf("failed to connect: %v", err),
			DeviceIP: device.IP,
			Context:  "SNMP connection",
		}
	}
	defer params.Conn.Close()

	// Initialize device info
	deviceInfo := &models.DeviceInfo{
		DeviceIP:  device.IP,
		OIDValues: make(map[string]string),
		Timestamp: time.Now().Format(time.RFC3339),
	}

	var sysDescr string

	logger.Info(fmt.Sprintf("Walking entire OID tree for device %s", device.IP))
	err = params.Walk("", func(pdu gosnmp.SnmpPDU) error {
		oid := pdu.Name
		var value string
		switch pdu.Type {
		case gosnmp.OctetString:
			if val, ok := pdu.Value.([]byte); ok {
				value = string(val)
			} else {
				value = fmt.Sprintf("%v", pdu.Value)
			}
		case gosnmp.Integer, gosnmp.Counter32, gosnmp.Gauge32, gosnmp.Counter64, gosnmp.TimeTicks:
			value = fmt.Sprintf("%d", pdu.Value)
		case gosnmp.ObjectIdentifier:
			value = fmt.Sprintf("%s", pdu.Value)
		default:
			value = fmt.Sprintf("%v", pdu.Value)
		}

		// Store OID value without translation for now
		// Translation will be handled by the MIB manager later
		deviceInfo.OIDValues[oid] = value
		logger.Debug(fmt.Sprintf("OID %s with value %s", oid, value))

		// Extract information for CI type detection
		if oid == ".1.3.6.1.2.1.1.1.0" { // sysDescr
			sysDescr = value
		}

		return nil
	})
	if err != nil {
		logger.Error(fmt.Sprintf("Failed to walk OID tree: %v", err))
		return nil, &errors.SNMPError{
			Code:     errors.ErrCodeSNMP,
			Message:  fmt.Sprintf("failed to walk OID tree: %v", err),
			DeviceIP: device.IP,
			Context:  "full OID walk",
		}
	}

	// Extract additional system information for better identification
	if sysDescr != "" {
		deviceInfo.SysDescr = sysDescr
	}

	// Try to get system name
	if sysName, exists := deviceInfo.OIDValues[".1.3.6.1.2.1.1.5.0"]; exists {
		deviceInfo.SysName = sysName
	}

	// Try to get system object ID
	if sysObjID, exists := deviceInfo.OIDValues[".1.3.6.1.2.1.1.2.0"]; exists {
		deviceInfo.SysObjectID = sysObjID
	}

	// Try to get system uptime
	if sysUptime, exists := deviceInfo.OIDValues[".1.3.6.1.2.1.1.3.0"]; exists {
		deviceInfo.SysUpTime = sysUptime
	}

	// Try to get system contact
	if sysContact, exists := deviceInfo.OIDValues[".1.3.6.1.2.1.1.4.0"]; exists {
		deviceInfo.SysContact = sysContact
	}

	// Try to get system location
	if sysLocation, exists := deviceInfo.OIDValues[".1.3.6.1.2.1.1.6.0"]; exists {
		deviceInfo.SysLocation = sysLocation
	}

	logger.Info(fmt.Sprintf("Scan completed for device %s with %d OID values", device.IP, len(deviceInfo.OIDValues)))
	return deviceInfo, nil
}

// Walk walks an OID tree and returns all OID values.
func (s *Scanner) Walk(device *models.DeviceConfig, oid string) (map[string]string, error) {
	// Set up SNMP connection
	snmp := &gosnmp.GoSNMP{
		Target:    device.IP,
		Port:      uint16(device.Port),
		Community: device.Community,
		Version:   s.getSNMPVersion(device.Version),
		Timeout:   time.Duration(device.Timeout) * time.Second,
		Retries:   device.Retries,
	}

	if err := snmp.Connect(); err != nil {
		return nil, &errors.SNMPError{
			Code:    errors.ErrConnectionFailed,
			Message: fmt.Sprintf("Failed to connect to %s: %v", device.IP, err),
		}
	}
	defer snmp.Conn.Close()

	// Walk the OID tree
	result := make(map[string]string)

	// Use a more efficient walk method with better error handling
	err := snmp.Walk(oid, func(pdu gosnmp.SnmpPDU) error {
		if pdu.Value == nil {
			return nil // Skip nil values
		}

		// Convert OID to string
		oidStr := pdu.Name
		if oidStr == "" {
			oidStr = fmt.Sprintf("%v", pdu.Name)
		}

		// Convert value to string
		var valueStr string
		switch v := pdu.Value.(type) {
		case []byte:
			valueStr = string(v)
		case string:
			valueStr = v
		default:
			valueStr = fmt.Sprintf("%v", v)
		}

		// Only log important OIDs to reduce verbosity
		if strings.Contains(oidStr, ".1.3.6.1.2.1.1.") || // System info
			strings.Contains(oidStr, ".1.3.6.1.2.1.2.2.1.") || // Interface info
			strings.Contains(oidStr, ".1.3.6.1.2.1.4.20.1.") { // IP info
			s.Logger.Debug("OID", oidStr, "with value", valueStr)
		}

		result[oidStr] = valueStr
		return nil
	})

	if err != nil {
		// Handle timeout errors more gracefully
		if strings.Contains(err.Error(), "timeout") {
			s.Logger.Warn("SNMP walk timeout for OID", oid, "on device", device.IP, "- continuing with partial results")
			// Return partial results instead of error
			return result, nil
		}

		return nil, &errors.SNMPError{
			Code:    errors.ErrWalkFailed,
			Message: fmt.Sprintf("Failed to walk OID tree: %v", err),
		}
	}

	return result, nil
}

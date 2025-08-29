package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"encoding/base64"

	"gopkg.in/yaml.v3"

	"github.com/matinshiralikhan/snmp-scanner/config"
	"github.com/matinshiralikhan/snmp-scanner/logging"
	"github.com/matinshiralikhan/snmp-scanner/mib"
	"github.com/matinshiralikhan/snmp-scanner/models"
	"github.com/matinshiralikhan/snmp-scanner/snmp"
)

var (
	Version   = "dev"
	BuildTime = "unknown"
)

func main() {
	fmt.Printf("SNMP Scanner v%s (built %s)\n", Version, BuildTime)

	// Load configuration
	cfg, err := config.LoadConfig("config.yaml")
	if err != nil {
		log.Fatalf("Failed to load configuration: %v", err)
	}

	// Initialize logger
	logger, err := logging.NewLogger(cfg.Logging.File.Path, cfg.Logging.Console.Enabled)
	if err != nil {
		log.Fatalf("Failed to initialize logger: %v", err)
	}

	logger.Info("SNMP Scanner starting...")
	logger.Info(fmt.Sprintf("Configuration loaded from: %s", "config.yaml"))

	// Initialize MIB manager
	mibManager := mib.NewMIBManager(
		cfg.Scanner.MIBDirectory,
		cfg.Scanner.MIBCachePath,
		cfg.Scanner.OIDDatabasePath,
		logger,
	)

	// Load MIBs
	logger.Info("Loading MIB files...")
	if err := mibManager.LoadMIBs(); err != nil {
		logger.Warn("Failed to load MIBs:", err)
		logger.Info("Continuing with basic scanning capabilities...")
	} else {
		logger.Info("MIB files loaded successfully")

		// Show database statistics
		stats := mibManager.GetDatabaseStats()
		logger.Info(fmt.Sprintf("OID Database Statistics: %+v", stats))
	}

	// Get critical OIDs for scanning
	criticalOIDs := mibManager.GetCriticalOIDs()
	if len(criticalOIDs) == 0 {
		logger.Info("No critical OIDs found, using default system OIDs")
		criticalOIDs = []string{
			".1.3.6.1.2.1.1.1.0", // sysDescr
			".1.3.6.1.2.1.1.2.0", // sysObjectID
			".1.3.6.1.2.1.1.3.0", // sysUpTime
			".1.3.6.1.2.1.1.4.0", // sysContact
			".1.3.6.1.2.1.1.5.0", // sysName
			".1.3.6.1.2.1.1.6.0", // sysLocation
		}
	}
	logger.Info(fmt.Sprintf("Critical OIDs for scanning: %d", len(criticalOIDs)))

	// Create output directory if it doesn't exist
	outputDir := filepath.Dir(cfg.Scanner.OutputPath)
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		logger.Error(fmt.Sprintf("Failed to create output directory: %v", err))
	}

	// Start scanning devices
	logger.Info("Starting device scanning...")
	results, errors := scanDevices(cfg, mibManager, criticalOIDs, logger)

	// Generate comprehensive output
	if err := generateOutput(cfg, results, errors, mibManager, logger); err != nil {
		logger.Error("Failed to generate output:", err)
	}

	logger.Info("SNMP Scanner completed")
}

// scanDevices scans all configured devices concurrently.
func scanDevices(cfg *config.Config, mibManager *mib.MIBManager, criticalOIDs []string, logger *logging.Logger) ([]*models.DeviceInfo, []error) {
	var results []*models.DeviceInfo
	var errors []error
	var mu sync.Mutex

	// Create worker pool
	deviceChan := make(chan models.DeviceConfig, len(cfg.Devices))
	resultChan := make(chan *models.DeviceInfo, len(cfg.Devices))
	errorChan := make(chan error, len(cfg.Devices))

	// Start workers
	var wg sync.WaitGroup
	for i := 0; i < cfg.Scanner.MaxDeviceWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for device := range deviceChan {
				deviceInfo, err := scanDevice(device, mibManager, criticalOIDs, logger)
				if err != nil {
					errorChan <- fmt.Errorf("device %s: %v", device.IP, err)
					continue
				}
				resultChan <- deviceInfo
			}
		}()
	}

	// Feed devices to workers
	go func() {
		for _, device := range cfg.Devices {
			deviceChan <- device
		}
		close(deviceChan)
	}()

	// Collect results
	go func() {
		wg.Wait()
		close(resultChan)
		close(errorChan)
	}()

	// Process results and errors
	for deviceInfo := range resultChan {
		mu.Lock()
		results = append(results, deviceInfo)
		mu.Unlock()
	}

	for err := range errorChan {
		mu.Lock()
		errors = append(errors, err)
		mu.Unlock()
	}

	logger.Info(fmt.Sprintf("Device scanning completed: %d successful, %d errors", len(results), len(errors)))
	return results, errors
}

// scanDevice scans a single device.
func scanDevice(device models.DeviceConfig, mibManager *mib.MIBManager, criticalOIDs []string, logger *logging.Logger) (*models.DeviceInfo, error) {
	logger.Info(fmt.Sprintf("Scanning device: %s", device.IP))

	// Use the SNMP scanner
	deviceInfo, err := snmp.ScanDevice(logger, device, criticalOIDs)
	if err != nil {
		return nil, err
	}

	// Enhance device information using MIB manager
	enhanceDeviceInfo(deviceInfo, mibManager, logger)

	// Detect CI type
	deviceInfo.CiType = mibManager.GetCIType(deviceInfo)

	logger.Info(fmt.Sprintf("Device scan completed: %s, CI Type: %s", device.IP, deviceInfo.CiType))
	return deviceInfo, nil
}

// enhanceDeviceInfo enhances device information using the MIB manager.
func enhanceDeviceInfo(deviceInfo *models.DeviceInfo, mibManager *mib.MIBManager, logger *logging.Logger) {
	// Extract additional information from OID values
	for oid, value := range deviceInfo.OIDValues {
		// Get OID mapping information
		mapping := mibManager.GetOIDMapping(oid)
		if mapping != nil {
			// Map OID value to appropriate field based on mapping
			mapOIDValueToField(deviceInfo, mapping, value, logger)
		}
	}

	// Extract interface information
	extractInterfaceInfo(deviceInfo, mibManager, logger)

	// Extract IP addresses
	extractIPAddresses(deviceInfo, mibManager, logger)

	// Set timestamp
	deviceInfo.Timestamp = time.Now().Format(time.RFC3339)
}

// mapOIDValueToField maps an OID value to the appropriate device field.
func mapOIDValueToField(deviceInfo *models.DeviceInfo, mapping *models.OIDMapping, value string, logger *logging.Logger) {
	switch mapping.Field {
	case "sys_descr":
		deviceInfo.SysDescr = value
	case "sys_name":
		deviceInfo.SysName = value
	case "sys_object_id":
		deviceInfo.SysObjectID = value
	case "sys_uptime":
		deviceInfo.SysUpTime = value
	case "sys_contact":
		deviceInfo.SysContact = value
	case "sys_location":
		deviceInfo.SysLocation = value
	case "mac_address":
		// This will be handled by interface extraction
		break
	case "ip_address":
		// This will be handled by IP extraction
		break
	default:
		// Store in extended info based on category
		storeExtendedInfo(deviceInfo, mapping, value)
	}
}

// storeExtendedInfo stores OID values in extended device information.
func storeExtendedInfo(deviceInfo *models.DeviceInfo, mapping *models.OIDMapping, value string) {
	switch mapping.Category {
	case "vendor_cisco":
		if deviceInfo.HardwareInfo == nil {
			deviceInfo.HardwareInfo = make(map[string]string)
		}
		deviceInfo.HardwareInfo[mapping.Field] = value
	case "vendor_hp":
		if deviceInfo.HardwareInfo == nil {
			deviceInfo.HardwareInfo = make(map[string]string)
		}
		deviceInfo.HardwareInfo[mapping.Field] = value
	case "vendor_juniper":
		if deviceInfo.HardwareInfo == nil {
			deviceInfo.HardwareInfo = make(map[string]string)
		}
		deviceInfo.HardwareInfo[mapping.Field] = value
	case "os_linux":
		if deviceInfo.ProcessInfo == nil {
			deviceInfo.ProcessInfo = make(map[string]string)
		}
		deviceInfo.ProcessInfo[mapping.Field] = value
	case "os_windows":
		if deviceInfo.ProcessInfo == nil {
			deviceInfo.ProcessInfo = make(map[string]string)
		}
		deviceInfo.ProcessInfo[mapping.Field] = value
	case "performance":
		if deviceInfo.NetworkInfo == nil {
			deviceInfo.NetworkInfo = make(map[string]string)
		}
		deviceInfo.NetworkInfo[mapping.Field] = value
	case "security":
		if deviceInfo.NetworkInfo == nil {
			deviceInfo.NetworkInfo = make(map[string]string)
		}
		deviceInfo.NetworkInfo[mapping.Field] = value
	case "environmental":
		if deviceInfo.HardwareInfo == nil {
			deviceInfo.HardwareInfo = make(map[string]string)
		}
		deviceInfo.HardwareInfo[mapping.Field] = value
	}
}

// extractInterfaceInfo extracts interface information from OID values.
func extractInterfaceInfo(deviceInfo *models.DeviceInfo, mibManager *mib.MIBManager, logger *logging.Logger) {
	// Use the new comprehensive parsing function
	interfaces := parseInterfaceInfo(deviceInfo.OIDValues)

	// Add IP addresses to interfaces if available
	for i, iface := range interfaces {
		var ipAddresses []string

		// Look for IP addresses associated with this interface
		for oid, value := range deviceInfo.OIDValues {
			// IP address table: .1.3.6.1.2.1.4.20.1.1.{ip} and .1.3.6.1.2.1.4.20.1.2.{ip}
			if strings.HasPrefix(oid, ".1.3.6.1.2.1.4.20.1.1.") {
				// This is an IP address
				ipAddr := value

				// Find the corresponding interface index for this IP
				ifIndexOID := strings.Replace(oid, ".1.1.", ".1.2.", 1)
				if ifIndexValue, exists := deviceInfo.OIDValues[ifIndexOID]; exists {
					if ifIndex, err := strconv.Atoi(ifIndexValue); err == nil && ifIndex == iface.Index {
						ipAddresses = append(ipAddresses, ipAddr)
					}
				}
			}
		}

		interfaces[i].IPAddresses = ipAddresses
	}

	// Set the interfaces in device info
	deviceInfo.Interfaces = interfaces

	logger.Info(fmt.Sprintf("Extracted %d interfaces with detailed information", len(interfaces)))
}

// extractIPAddresses extracts IP address information from OID values.
func extractIPAddresses(deviceInfo *models.DeviceInfo, mibManager *mib.MIBManager, logger *logging.Logger) {
	var ipAddresses []string

	// Look for IP address OIDs
	for oid, value := range deviceInfo.OIDValues {
		if strings.Contains(oid, ".1.3.6.1.2.1.4.20.1.1") { // ipAdEntAddr
			ipAddresses = append(ipAddresses, value)
		}
	}

	if len(ipAddresses) > 0 {
		deviceInfo.IPAddresses = ipAddresses
	}
}

// generateOutput generates comprehensive output in the configured format.
func generateOutput(cfg *config.Config, results []*models.DeviceInfo, errors []error, mibManager *mib.MIBManager, logger *logging.Logger) error {
	// Create output structure
	output := map[string]interface{}{
		"scan_info": map[string]interface{}{
			"timestamp":       time.Now().Format(time.RFC3339),
			"total_devices":   len(results),
			"successful":      len(results),
			"errors":          len(errors),
			"scanner_version": Version,
			"build_time":      BuildTime,
		},
		"devices": results,
		"errors":  errors,
	}

	// Add OID database statistics if enabled
	if cfg.Scanner.EnableOIDDatabase {
		stats := mibManager.GetDatabaseStats()
		output["oid_database_stats"] = stats
	}

	// Generate output based on configuration
	switch cfg.Scanner.OutputFormat {
	case "yaml":
		return generateYAMLOutput(cfg.Scanner.OutputPath, output, logger)
	case "json":
		return generateJSONOutput(cfg.Scanner.OutputPath, output, logger)
	default:
		return fmt.Errorf("unsupported output format: %s", cfg.Scanner.OutputFormat)
	}
}

// generateYAMLOutput generates YAML output.
func generateYAMLOutput(outputPath string, output map[string]interface{}, logger *logging.Logger) error {
	data, err := yaml.Marshal(output)
	if err != nil {
		return fmt.Errorf("failed to marshal YAML: %v", err)
	}

	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write YAML file: %v", err)
	}

	logger.Info(fmt.Sprintf("YAML output generated: %s", outputPath))
	return nil
}

// generateJSONOutput generates JSON output.
func generateJSONOutput(outputPath string, output map[string]interface{}, logger *logging.Logger) error {
	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %v", err)
	}

	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("failed to write JSON file: %v", err)
	}

	logger.Info(fmt.Sprintf("JSON output generated: %s", outputPath))
	return nil
}

// parseInterfaceInfo parses SNMP interface data and returns structured information
func parseInterfaceInfo(oidValues map[string]string) []models.InterfaceInfo {
	interfaces := make(map[int]*models.InterfaceInfo)

	// Parse interface data by index
	for oid, value := range oidValues {
		// Interface index: .1.3.6.1.2.1.2.2.1.1.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.1.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
				}
			}
		}

		// Interface description: .1.3.6.1.2.1.2.2.1.2.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.2.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
					interfaces[index].Description = value
				}
			}
		}

		// Interface type: .1.3.6.1.2.1.2.2.1.3.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.3.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
					if typeNum, err := strconv.Atoi(value); err == nil {
						interfaces[index].Type = getInterfaceTypeName(typeNum)
					}
				}
			}
		}

		// Interface MTU: .1.3.6.1.2.1.2.2.1.4.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.4.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
					if mtu, err := strconv.Atoi(value); err == nil {
						interfaces[index].MTU = mtu
					}
				}
			}
		}

		// Interface speed: .1.3.6.1.2.1.2.2.1.5.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.5.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
					if speed, err := strconv.Atoi(value); err == nil {
						interfaces[index].Speed = formatSpeed(speed)
					}
				}
			}
		}

		// Interface MAC address: .1.3.6.1.2.1.2.2.1.6.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.6.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
					interfaces[index].MACAddress = formatMACAddress(value)
				}
			}
		}

		// Interface admin status: .1.3.6.1.2.1.2.2.1.7.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.7.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
					if status, err := strconv.Atoi(value); err == nil {
						interfaces[index].AdminStatus = getInterfaceStatus(status)
					}
				}
			}
		}

		// Interface operational status: .1.3.6.1.2.1.2.2.1.8.{index}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.2.2.1.8.") {
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				indexStr := parts[11]
				if index, err := strconv.Atoi(indexStr); err == nil {
					if interfaces[index] == nil {
						interfaces[index] = &models.InterfaceInfo{Index: index}
					}
					if status, err := strconv.Atoi(value); err == nil {
						interfaces[index].OperStatus = getInterfaceStatus(status)
					}
				}
			}
		}
	}

	// Convert map to slice and filter out empty interfaces
	var result []models.InterfaceInfo
	for _, iface := range interfaces {
		if iface.Description != "" || iface.MACAddress != "" {
			result = append(result, *iface)
		}
	}

	// Sort by index
	sort.Slice(result, func(i, j int) bool {
		return result[i].Index < result[j].Index
	})

	return result
}

// getInterfaceTypeName returns human-readable interface type name
func getInterfaceTypeName(typeNum int) string {
	types := map[int]string{
		1:   "Other",
		6:   "Ethernet",
		24:  "Loopback",
		131: "Tunnel",
	}

	if name, exists := types[typeNum]; exists {
		return name
	}
	return fmt.Sprintf("Unknown(%d)", typeNum)
}

// getInterfaceStatus returns human-readable interface status
func getInterfaceStatus(status int) string {
	statuses := map[int]string{
		1: "Up",
		2: "Down",
	}

	if name, exists := statuses[status]; exists {
		return name
	}
	return fmt.Sprintf("Unknown(%d)", status)
}

// formatSpeed formats interface speed to human-readable format
func formatSpeed(speed int) string {
	if speed == 0 {
		return "Unknown"
	}

	// Convert to appropriate units
	if speed >= 1000000000 {
		return fmt.Sprintf("%.1f Gbps", float64(speed)/1000000000)
	} else if speed >= 1000000 {
		return fmt.Sprintf("%.1f Mbps", float64(speed)/1000000)
	} else if speed >= 1000 {
		return fmt.Sprintf("%.1f Kbps", float64(speed)/1000)
	} else {
		return fmt.Sprintf("%d bps", speed)
	}
}

// formatMACAddress formats MAC address from binary data
func formatMACAddress(value string) string {
	// Handle binary data (common in SNMP)
	if strings.HasPrefix(value, "!!binary ") {
		// Remove !!binary prefix and decode
		binaryStr := strings.TrimPrefix(value, "!!binary ")
		if decoded, err := base64.StdEncoding.DecodeString(binaryStr); err == nil {
			return formatMACBytes(decoded)
		}
	}

	// Handle hex string
	if len(value) == 6 {
		return formatMACBytes([]byte(value))
	}

	// Handle other formats
	return value
}

// formatMACBytes formats MAC address bytes to standard format
func formatMACBytes(bytes []byte) string {
	if len(bytes) != 6 {
		return fmt.Sprintf("%x", bytes)
	}

	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5])
}

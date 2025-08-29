package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/matinshiralikhan/snmp-scanner/models"
)

// HumanReadableOutput generates human-readable output for device information
type HumanReadableOutput struct {
	OutputPath string
	Timestamp  time.Time
}

// NewHumanReadableOutput creates a new human-readable output generator
func NewHumanReadableOutput(outputPath string) *HumanReadableOutput {
	return &HumanReadableOutput{
		OutputPath: outputPath,
		Timestamp:  time.Now(),
	}
}

// Generate generates human-readable output for all devices
func (h *HumanReadableOutput) Generate(devices []*models.DeviceInfo) error {
	// Create output directory if it doesn't exist
	outputDir := filepath.Dir(h.OutputPath)
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("failed to create output directory: %v", err)
	}

	// Generate the output content
	content := h.generateContent(devices)

	// Write to file
	if err := os.WriteFile(h.OutputPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write output file: %v", err)
	}

	return nil
}

// generateContent creates the human-readable content
func (h *HumanReadableOutput) generateContent(devices []*models.DeviceInfo) string {
	var content strings.Builder

	// Header
	content.WriteString(strings.Repeat("=", 80) + "\n")
	content.WriteString("                    SNMP SCANNER - HUMAN READABLE REPORT\n")
	content.WriteString(strings.Repeat("=", 80) + "\n")
	content.WriteString(fmt.Sprintf("Generated: %s\n", h.Timestamp.Format("2006-01-02 15:04:05")))
	content.WriteString(fmt.Sprintf("Total Devices Scanned: %d\n", len(devices)))
	content.WriteString(strings.Repeat("=", 80) + "\n\n")

	// Device details
	for i, device := range devices {
		content.WriteString(h.generateDeviceReport(device, i+1))
		if i < len(devices)-1 {
			content.WriteString("\n" + strings.Repeat("-", 80) + "\n\n")
		}
	}

	// Footer
	content.WriteString("\n" + strings.Repeat("=", 80) + "\n")
	content.WriteString("                                    END OF REPORT\n")
	content.WriteString(strings.Repeat("=", 80) + "\n")

	return content.String()
}

// generateDeviceReport creates a detailed report for a single device
func (h *HumanReadableOutput) generateDeviceReport(device *models.DeviceInfo, deviceNumber int) string {
	var report strings.Builder

	// Device header
	report.WriteString(fmt.Sprintf("DEVICE #%d\n", deviceNumber))
	report.WriteString(strings.Repeat("=", 40) + "\n")

	// Basic device information
	report.WriteString("📱 BASIC DEVICE INFORMATION\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	report.WriteString(fmt.Sprintf("IP Address:        %s\n", device.DeviceIP))
	report.WriteString(fmt.Sprintf("Device Type:        %s\n", device.CiType))
	report.WriteString(fmt.Sprintf("System Name:        %s\n", h.formatValue(device.SysName)))
	report.WriteString(fmt.Sprintf("System Description: %s\n", h.formatValue(device.SysDescr)))
	report.WriteString(fmt.Sprintf("System Location:    %s\n", h.formatValue(device.SysLocation)))
	report.WriteString(fmt.Sprintf("System Contact:     %s\n", h.formatValue(device.SysContact)))
	report.WriteString(fmt.Sprintf("System Uptime:      %s\n", h.formatValue(device.SysUpTime)))
	report.WriteString(fmt.Sprintf("Object ID:          %s\n", h.formatValue(device.SysObjectID)))
	report.WriteString(fmt.Sprintf("Timestamp:          %s\n", device.Timestamp))
	report.WriteString("\n")

	// Hardware information
	report.WriteString("🔧 HARDWARE INFORMATION\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	report.WriteString(fmt.Sprintf("Manufacturer:       %s\n", h.formatValue(device.Manufacturer)))
	report.WriteString(fmt.Sprintf("Model:              %s\n", h.formatValue(device.Model)))
	report.WriteString(fmt.Sprintf("Serial Number:      %s\n", h.formatValue(device.SerialNumber)))
	report.WriteString(fmt.Sprintf("Firmware Version:   %s\n", h.formatValue(device.FirmwareVersion)))
	report.WriteString("\n")

	// Network interfaces
	report.WriteString("🌐 NETWORK INTERFACES\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	if len(device.Interfaces) > 0 {
		for i, iface := range device.Interfaces {
			report.WriteString(fmt.Sprintf("Interface #%d:\n", i+1))
			report.WriteString(fmt.Sprintf("  Index:        %d\n", iface.Index))
			report.WriteString(fmt.Sprintf("  Description:  %s\n", h.formatValue(iface.Description)))
			report.WriteString(fmt.Sprintf("  Type:         %s\n", h.formatValue(iface.Type)))
			report.WriteString(fmt.Sprintf("  MAC Address:  %s\n", h.formatValue(iface.MACAddress)))
			report.WriteString(fmt.Sprintf("  MTU:          %d\n", iface.MTU))
			report.WriteString(fmt.Sprintf("  Speed:        %s\n", h.formatValue(iface.Speed)))
			report.WriteString(fmt.Sprintf("  Admin Status: %s\n", h.formatValue(iface.AdminStatus)))
			report.WriteString(fmt.Sprintf("  Oper Status:  %s\n", h.formatValue(iface.OperStatus)))
			report.WriteString(fmt.Sprintf("  Duplex:       %s\n", h.formatValue(iface.Duplex)))
			report.WriteString(fmt.Sprintf("  VLAN:         %s\n", h.formatValue(iface.VLAN)))
			if len(iface.IPAddresses) > 0 {
				report.WriteString(fmt.Sprintf("  IP Addresses: %s\n", strings.Join(iface.IPAddresses, ", ")))
			}
			report.WriteString("\n")
		}
	} else {
		report.WriteString("No interface information available\n\n")
	}

	// IP addresses
	report.WriteString("🌍 IP ADDRESSES\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	if len(device.IPAddresses) > 0 {
		for i, ip := range device.IPAddresses {
			report.WriteString(fmt.Sprintf("IP #%d: %s\n", i+1, ip))
		}
	} else {
		report.WriteString("No IP address information available\n")
	}
	report.WriteString("\n")

	// Hardware details from OID values
	report.WriteString("💾 HARDWARE DETAILS\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	h.writeHardwareDetails(&report, device)
	report.WriteString("\n")

	// Operating system information
	report.WriteString("🖥️  OPERATING SYSTEM\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	h.writeOSDetails(&report, device)
	report.WriteString("\n")

	// Performance metrics
	report.WriteString("📊 PERFORMANCE METRICS\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	h.writePerformanceMetrics(&report, device)
	report.WriteString("\n")

	// Raw OID values (for debugging)
	report.WriteString("🔍 RAW OID VALUES\n")
	report.WriteString(strings.Repeat("-", 30) + "\n")
	if len(device.OIDValues) > 0 {
		for oid, value := range device.OIDValues {
			report.WriteString(fmt.Sprintf("OID: %s\n", oid))
			report.WriteString(fmt.Sprintf("Value: %s\n", h.formatValue(value)))
			report.WriteString("\n")
		}
	} else {
		report.WriteString("No OID values available\n")
	}

	return report.String()
}

// formatValue formats a value for human reading
func (h *HumanReadableOutput) formatValue(value string) string {
	if value == "" {
		return "N/A"
	}

	// Remove binary/hex prefixes if present
	if strings.HasPrefix(value, "0x") {
		return value[2:]
	}

	// Convert common SNMP values to human-readable format
	switch value {
	case "1":
		return "Yes/Enabled"
	case "0":
		return "No/Disabled"
	case "2":
		return "Unknown"
	default:
		return value
	}
}

// writeHardwareDetails writes hardware-specific information
func (h *HumanReadableOutput) writeHardwareDetails(report *strings.Builder, device *models.DeviceInfo) {
	// Memory information from Linux OIDs
	if memTotal, exists := device.OIDValues[".1.3.6.1.4.1.2021.4.1.0"]; exists {
		report.WriteString(fmt.Sprintf("Total Memory:       %s KB\n", h.formatValue(memTotal)))
	}
	if memAvail, exists := device.OIDValues[".1.3.6.1.4.1.2021.4.2.0"]; exists {
		report.WriteString(fmt.Sprintf("Available Memory:   %s KB\n", h.formatValue(memAvail)))
	}
	if memBuffer, exists := device.OIDValues[".1.3.6.1.4.1.2021.4.3.0"]; exists {
		report.WriteString(fmt.Sprintf("Buffer Memory:      %s KB\n", h.formatValue(memBuffer)))
	}
	if memCached, exists := device.OIDValues[".1.3.6.1.4.1.2021.4.4.0"]; exists {
		report.WriteString(fmt.Sprintf("Cached Memory:      %s KB\n", h.formatValue(memCached)))
	}
	if memShared, exists := device.OIDValues[".1.3.6.1.4.1.2021.4.5.0"]; exists {
		report.WriteString(fmt.Sprintf("Shared Memory:      %s KB\n", h.formatValue(memShared)))
	}
	if memSwapTotal, exists := device.OIDValues[".1.3.6.1.4.1.2021.4.6.0"]; exists {
		report.WriteString(fmt.Sprintf("Total Swap:         %s KB\n", h.formatValue(memSwapTotal)))
	}
	if memSwapFree, exists := device.OIDValues[".1.3.6.1.4.1.2021.4.7.0"]; exists {
		report.WriteString(fmt.Sprintf("Free Swap:          %s KB\n", h.formatValue(memSwapFree)))
	}

	// CPU information from Linux OIDs
	if load1, exists := device.OIDValues[".1.3.6.1.4.1.2021.11.1.0"]; exists {
		report.WriteString(fmt.Sprintf("CPU Load (1 min):   %s\n", h.formatValue(load1)))
	}
	if load5, exists := device.OIDValues[".1.3.6.1.4.1.2021.11.2.0"]; exists {
		report.WriteString(fmt.Sprintf("CPU Load (5 min):   %s\n", h.formatValue(load5)))
	}
	if load15, exists := device.OIDValues[".1.3.6.1.4.1.2021.11.3.0"]; exists {
		report.WriteString(fmt.Sprintf("CPU Load (15 min):  %s\n", h.formatValue(load15)))
	}

	// CPU details from Linux OIDs
	if cpuUser, exists := device.OIDValues[".1.3.6.1.4.1.2021.10.1.4.1"]; exists {
		report.WriteString(fmt.Sprintf("CPU User:           %s%%\n", h.formatValue(cpuUser)))
	}
	if cpuSystem, exists := device.OIDValues[".1.3.6.1.4.1.2021.10.1.5.1"]; exists {
		report.WriteString(fmt.Sprintf("CPU System:         %s%%\n", h.formatValue(cpuSystem)))
	}
	if cpuIdle, exists := device.OIDValues[".1.3.6.1.4.1.2021.10.1.6.1"]; exists {
		report.WriteString(fmt.Sprintf("CPU Idle:           %s%%\n", h.formatValue(cpuIdle)))
	}
	if cpuWait, exists := device.OIDValues[".1.3.6.1.4.1.2021.10.1.8.1"]; exists {
		report.WriteString(fmt.Sprintf("CPU Wait:           %s%%\n", h.formatValue(cpuWait)))
	}

	// Host Resources MIB information
	if hrUptime, exists := device.OIDValues[".1.3.6.1.2.1.25.1.1.0"]; exists {
		uptime := h.formatUptime(hrUptime)
		report.WriteString(fmt.Sprintf("System Uptime:      %s\n", uptime))
	}

	// Storage information from Host Resources
	h.writeStorageInfo(report, device)

	// Process information from Host Resources
	h.writeProcessInfo(report, device)
}

// writeOSDetails writes operating system information
func (h *HumanReadableOutput) writeOSDetails(report *strings.Builder, device *models.DeviceInfo) {
	// Try to extract OS information from various sources
	osInfo := h.extractOSInfo(device)

	if osInfo.Name != "" {
		report.WriteString(fmt.Sprintf("OS Name:            %s\n", osInfo.Name))
	}
	if osInfo.Version != "" {
		report.WriteString(fmt.Sprintf("OS Version:         %s\n", osInfo.Version))
	}
	if osInfo.Kernel != "" {
		report.WriteString(fmt.Sprintf("Kernel:             %s\n", osInfo.Kernel))
	}
	if osInfo.Architecture != "" {
		report.WriteString(fmt.Sprintf("Architecture:       %s\n", osInfo.Architecture))
	}
	if osInfo.Distribution != "" {
		report.WriteString(fmt.Sprintf("Distribution:       %s\n", osInfo.Distribution))
	}
}

// writePerformanceMetrics writes performance-related information
func (h *HumanReadableOutput) writePerformanceMetrics(report *strings.Builder, device *models.DeviceInfo) {
	// Interface statistics
	if len(device.Interfaces) > 0 {
		report.WriteString("Interface Statistics:\n")
		for i, iface := range device.Interfaces {
			report.WriteString(fmt.Sprintf("  Interface #%d (%s):\n", i+1, h.formatValue(iface.Description)))
			// Add more performance metrics here if available
		}
	}

	// System performance
	if uptime, exists := device.HardwareInfo["uptime"]; exists {
		report.WriteString(fmt.Sprintf("System Uptime:      %s\n", h.formatValue(uptime)))
	}
}

// OSInfo represents operating system information
type OSInfo struct {
	Name         string
	Version      string
	Kernel       string
	Architecture string
	Distribution string
}

// extractOSInfo extracts OS information from device data
func (h *HumanReadableOutput) extractOSInfo(device *models.DeviceInfo) OSInfo {
	osInfo := OSInfo{}

	// Try to extract from sysDescr
	if device.SysDescr != "" {
		descr := strings.ToLower(device.SysDescr)

		// Linux detection
		if strings.Contains(descr, "linux") {
			osInfo.Name = "Linux"
			if strings.Contains(descr, "ubuntu") {
				osInfo.Distribution = "Ubuntu"
			} else if strings.Contains(descr, "centos") {
				osInfo.Distribution = "CentOS"
			} else if strings.Contains(descr, "redhat") || strings.Contains(descr, "rhel") {
				osInfo.Distribution = "Red Hat Enterprise Linux"
			} else if strings.Contains(descr, "debian") {
				osInfo.Distribution = "Debian"
			}
		}

		// Windows detection
		if strings.Contains(descr, "windows") {
			osInfo.Name = "Windows"
			if strings.Contains(descr, "server") {
				osInfo.Distribution = "Windows Server"
			} else {
				osInfo.Distribution = "Windows"
			}
		}

		// Cisco detection
		if strings.Contains(descr, "cisco") {
			osInfo.Name = "Cisco IOS"
		}

		// Juniper detection
		if strings.Contains(descr, "juniper") {
			osInfo.Name = "Juniper JunOS"
		}
	}

	// Try to extract from OID values
	for oid, value := range device.OIDValues {
		switch oid {
		case ".1.3.6.1.4.1.2021.11.1.0": // Linux load average
			if osInfo.Name == "" {
				osInfo.Name = "Linux"
			}
		case ".1.3.6.1.4.1.77.1.2.1.0": // Windows product name
			if osInfo.Name == "" {
				osInfo.Name = "Windows"
			}
			osInfo.Distribution = value
		}
	}

	return osInfo
}

// formatUptime formats uptime value to human readable format
func (h *HumanReadableOutput) formatUptime(uptimeStr string) string {
	if uptimeStr == "" {
		return "N/A"
	}

	// Try to parse as integer (centiseconds)
	if uptime, err := strconv.ParseInt(uptimeStr, 10, 64); err == nil {
		// Convert centiseconds to seconds
		seconds := uptime / 100
		days := seconds / 86400
		hours := (seconds % 86400) / 3600
		minutes := (seconds % 3600) / 60
		secs := seconds % 60

		if days > 0 {
			return fmt.Sprintf("%d days, %d hours, %d minutes", days, hours, minutes)
		} else if hours > 0 {
			return fmt.Sprintf("%d hours, %d minutes", hours, minutes)
		} else if minutes > 0 {
			return fmt.Sprintf("%d minutes, %d seconds", minutes, secs)
		} else {
			return fmt.Sprintf("%d seconds", secs)
		}
	}

	return uptimeStr
}

// writeStorageInfo writes storage information from Host Resources MIB
func (h *HumanReadableOutput) writeStorageInfo(report *strings.Builder, device *models.DeviceInfo) {
	// Look for storage information in OID values
	for oid, value := range device.OIDValues {
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.25.2.3.1.3.") {
			// Extract storage description
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				index := parts[11]
				report.WriteString(fmt.Sprintf("Storage %s:         %s\n", index, h.formatValue(value)))
			}
		}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.25.2.3.1.5.") {
			// Extract storage size
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				if size, err := strconv.ParseInt(value, 10, 64); err == nil {
					report.WriteString(fmt.Sprintf("  Size:             %s KB\n", h.formatBytes(size)))
				}
			}
		}
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.25.2.3.1.6.") {
			// Extract storage used
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				if used, err := strconv.ParseInt(value, 10, 64); err == nil {
					report.WriteString(fmt.Sprintf("  Used:             %s KB\n", h.formatBytes(used)))
				}
			}
		}
	}
}

// writeProcessInfo writes process information from Host Resources MIB
func (h *HumanReadableOutput) writeProcessInfo(report *strings.Builder, device *models.DeviceInfo) {
	// Look for process information in OID values
	for oid, value := range device.OIDValues {
		if strings.HasPrefix(oid, ".1.3.6.1.2.1.25.4.2.1.2.") {
			// Extract process name
			parts := strings.Split(oid, ".")
			if len(parts) >= 12 {
				index := parts[11]
				report.WriteString(fmt.Sprintf("Process %s:         %s\n", index, h.formatValue(value)))
			}
		}
	}
}

// formatBytes formats bytes to human readable format
func (h *HumanReadableOutput) formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

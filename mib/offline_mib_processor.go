package mib

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// OfflineMIBProcessor handles offline MIB file processing
type OfflineMIBProcessor struct {
	mibFiles        []string
	compiledMIBs    map[string]*CompiledMIB
	oidTranslations map[string]*OIDTranslation
	processedFiles  map[string]bool
	errors          []string
	Logger          Logger
}

// CompiledMIB represents a processed MIB file
type CompiledMIB struct {
	Name          string
	Vendor        string
	Description   string
	OIDs          map[string]*OIDDefinition
	Traps         map[string]*TrapDefinition
	Notifications map[string]*NotificationDefinition
	Imports       []string
	Exports       []string
	LastModified  string
}

// OIDDefinition represents an OID definition from MIB
type OIDDefinition struct {
	Name        string
	Description string
	Syntax      string
	Access      string
	Status      string
	Units       string
	Default     interface{}
	Parent      string
	Children    []string
	Index       string
}

// TrapDefinition represents a trap definition from MIB
type TrapDefinition struct {
	Name        string
	Description string
	OID         string
	Variables   []string
}

// NotificationDefinition represents a notification definition from MIB
type NotificationDefinition struct {
	Name        string
	Description string
	OID         string
	Variables   []string
}

// OIDTranslation represents a translation from OID to human-readable information
type OIDTranslation struct {
	OID         string
	Name        string
	Description string
	Category    string
	Vendor      string
	MIBFile     string
	DataType    string
	Units       string
	Critical    bool
}

// NewOfflineMIBProcessor creates a new offline MIB processor
func NewOfflineMIBProcessor() *OfflineMIBProcessor {
	return &OfflineMIBProcessor{
		compiledMIBs:    make(map[string]*CompiledMIB),
		oidTranslations: make(map[string]*OIDTranslation),
		processedFiles:  make(map[string]bool),
		errors:          make([]string, 0),
	}
}

// ProcessMIBDirectory processes all MIB files in a directory
func (omp *OfflineMIBProcessor) ProcessMIBDirectory(directory string) error {
	omp.Logger.Info("Processing MIB directory:", directory)

	// Walk through directory
	err := filepath.Walk(directory, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip directories
		if info.IsDir() {
			return nil
		}

		// Process only .mib files
		if strings.HasSuffix(strings.ToLower(info.Name()), ".mib") {
			omp.mibFiles = append(omp.mibFiles, path)
		}

		return nil
	})

	if err != nil {
		return fmt.Errorf("failed to walk MIB directory: %v", err)
	}

	omp.Logger.Info("Found", len(omp.mibFiles), "MIB files")

	// Process each MIB file
	for _, mibFile := range omp.mibFiles {
		if err := omp.ProcessMIBFile(mibFile); err != nil {
			omp.errors = append(omp.errors, fmt.Sprintf("Failed to process %s: %v", mibFile, err))
			omp.Logger.Warn("Failed to process MIB file:", mibFile, "Error:", err)
		}
	}

	omp.Logger.Info("Processed", len(omp.compiledMIBs), "MIB files successfully")
	omp.Logger.Info("Generated", len(omp.oidTranslations), "OID translations")

	if len(omp.errors) > 0 {
		omp.Logger.Warn("Encountered", len(omp.errors), "errors during processing")
	}

	return nil
}

// ProcessMIBFile processes a single MIB file
func (omp *OfflineMIBProcessor) ProcessMIBFile(filePath string) error {
	if omp.processedFiles[filePath] {
		omp.Logger.Debug("MIB file already processed:", filePath)
		return nil
	}

	omp.Logger.Debug("Processing MIB file:", filePath)

	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open MIB file: %v", err)
	}
	defer file.Close()

	// Create new compiled MIB
	compiledMIB := &CompiledMIB{
		Name:          filepath.Base(filePath),
		OIDs:          make(map[string]*OIDDefinition),
		Traps:         make(map[string]*TrapDefinition),
		Notifications: make(map[string]*NotificationDefinition),
		Imports:       make([]string, 0),
		Exports:       make([]string, 0),
	}

	// Detect vendor from filename or content
	compiledMIB.Vendor = omp.detectVendor(filePath)

	scanner := bufio.NewScanner(file)
	lineNumber := 0

	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())

		// Skip comments and empty lines
		if line == "" || strings.HasPrefix(line, "--") || strings.HasPrefix(line, "//") {
			continue
		}

		// Process different MIB constructs
		if err := omp.processMIBLine(line, compiledMIB, lineNumber); err != nil {
			omp.Logger.Debug("Warning processing line", lineNumber, ":", err)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading MIB file: %v", err)
	}

	// Store compiled MIB
	omp.compiledMIBs[filePath] = compiledMIB
	omp.processedFiles[filePath] = true

	// Generate OID translations
	omp.generateOIDTranslations(compiledMIB, filePath)

	return nil
}

// processMIBLine processes a single line from MIB file
func (omp *OfflineMIBProcessor) processMIBLine(line string, mib *CompiledMIB, lineNumber int) error {
	// Remove comments
	if idx := strings.Index(line, "--"); idx != -1 {
		line = strings.TrimSpace(line[:idx])
	}

	// Skip empty lines after comment removal
	if line == "" {
		return nil
	}

	// Process MODULE-IDENTITY
	if strings.Contains(line, "MODULE-IDENTITY") {
		return omp.processModuleIdentity(line, mib)
	}

	// Process OBJECT-TYPE definitions
	if strings.Contains(line, "OBJECT-TYPE") {
		return omp.processObjectType(line, mib)
	}

	// Process TRAP-TYPE definitions
	if strings.Contains(line, "TRAP-TYPE") {
		return omp.processTrapType(line, mib)
	}

	// Process NOTIFICATION-TYPE definitions
	if strings.Contains(line, "NOTIFICATION-TYPE") {
		return omp.processNotificationType(line, mib)
	}

	// Process IMPORTS
	if strings.Contains(line, "IMPORTS") {
		return omp.processImports(line, mib)
	}

	// Process EXPORTS
	if strings.Contains(line, "EXPORTS") {
		return omp.processExports(line, mib)
	}

	return nil
}

// processModuleIdentity processes MODULE-IDENTITY section
func (omp *OfflineMIBProcessor) processModuleIdentity(line string, mib *CompiledMIB) error {
	// Extract module description
	if strings.Contains(line, "DESCRIPTION") {
		// Simple extraction - in real implementation, would need more sophisticated parsing
		if desc := extractQuotedString(line); desc != "" {
			mib.Description = desc
		}
	}
	return nil
}

// processObjectType processes OBJECT-TYPE definition
func (omp *OfflineMIBProcessor) processObjectType(line string, mib *CompiledMIB) error {
	// Extract object name and OID
	// This is a simplified parser - real implementation would need ASN.1 parser

	// Look for object name (usually starts with letter)
	re := regexp.MustCompile(`(\w+)\s+OBJECT-TYPE`)
	matches := re.FindStringSubmatch(line)
	if len(matches) < 2 {
		return nil
	}

	objectName := matches[1]

	// Create OID definition
	oidDef := &OIDDefinition{
		Name: objectName,
	}

	// Try to extract description from next lines
	// In real implementation, would need to look ahead

	mib.OIDs[objectName] = oidDef

	return nil
}

// processTrapType processes TRAP-TYPE definition
func (omp *OfflineMIBProcessor) processTrapType(line string, mib *CompiledMIB) error {
	// Extract trap name
	re := regexp.MustCompile(`(\w+)\s+TRAP-TYPE`)
	matches := re.FindStringSubmatch(line)
	if len(matches) < 2 {
		return nil
	}

	trapName := matches[1]

	// Create trap definition
	trapDef := &TrapDefinition{
		Name: trapName,
	}

	mib.Traps[trapName] = trapDef

	return nil
}

// processNotificationType processes NOTIFICATION-TYPE definition
func (omp *OfflineMIBProcessor) processNotificationType(line string, mib *CompiledMIB) error {
	// Extract notification name
	re := regexp.MustCompile(`(\w+)\s+NOTIFICATION-TYPE`)
	matches := re.FindStringSubmatch(line)
	if len(matches) < 2 {
		return nil
	}

	notificationName := matches[1]

	// Create notification definition
	notificationDef := &NotificationDefinition{
		Name: notificationName,
	}

	mib.Notifications[notificationName] = notificationDef

	return nil
}

// processImports processes IMPORTS section
func (omp *OfflineMIBProcessor) processImports(line string, mib *CompiledMIB) error {
	// Extract imported modules
	if strings.Contains(line, "FROM") {
		// Simple extraction - real implementation would need more sophisticated parsing
		parts := strings.Split(line, "FROM")
		if len(parts) > 1 {
			importModule := strings.TrimSpace(parts[1])
			if !strings.Contains(importModule, " ") {
				mib.Imports = append(mib.Imports, importModule)
			}
		}
	}
	return nil
}

// processExports processes EXPORTS section
func (omp *OfflineMIBProcessor) processExports(line string, mib *CompiledMIB) error {
	// Extract exported objects
	// This is a simplified parser
	re := regexp.MustCompile(`(\w+)`)
	matches := re.FindAllString(line, -1)
	for _, match := range matches {
		if match != "EXPORTS" && match != ";" {
			mib.Exports = append(mib.Exports, match)
		}
	}
	return nil
}

// detectVendor detects vendor from filename or content
func (omp *OfflineMIBProcessor) detectVendor(filePath string) string {
	filename := strings.ToLower(filepath.Base(filePath))

	// Vendor detection from filename
	vendorPatterns := map[string][]string{
		"cisco":      {"cisco", "ios", "nx-os", "cat", "catalyst"},
		"juniper":    {"juniper", "jnx", "junos", "mx", "ex", "qfx"},
		"hp":         {"hp", "procurve", "comware", "h3c"},
		"dell":       {"dell", "powerconnect", "force10"},
		"fortinet":   {"fortinet", "fortigate", "forti"},
		"paloalto":   {"palo", "pan", "paloalto"},
		"checkpoint": {"checkpoint", "cp", "gaia"},
		"f5":         {"f5", "bigip", "ltm"},
		"vmware":     {"vmware", "esx", "vsphere"},
		"microsoft":  {"microsoft", "windows", "mib-2"},
		"mikrotik":   {"mikrotik", "routeros"},
		"ubiquiti":   {"ubiquiti", "ubnt", "unifi"},
	}

	for vendor, patterns := range vendorPatterns {
		for _, pattern := range patterns {
			if strings.Contains(filename, pattern) {
				return vendor
			}
		}
	}

	return "unknown"
}

// generateOIDTranslations generates OID translations from compiled MIB
func (omp *OfflineMIBProcessor) generateOIDTranslations(mib *CompiledMIB, filePath string) {
	for objectName, oidDef := range mib.OIDs {
		// Create translation
		translation := &OIDTranslation{
			Name:        oidDef.Name,
			Description: oidDef.Description,
			Category:    omp.categorizeOID(objectName),
			Vendor:      mib.Vendor,
			MIBFile:     filePath,
			DataType:    oidDef.Syntax,
			Units:       oidDef.Units,
			Critical:    omp.isCriticalOID(objectName),
		}

		// Store translation by object name (would need OID mapping in real implementation)
		omp.oidTranslations[objectName] = translation
	}
}

// categorizeOID categorizes OID based on name patterns
func (omp *OfflineMIBProcessor) categorizeOID(objectName string) string {
	objectNameLower := strings.ToLower(objectName)

	// System category
	if strings.Contains(objectNameLower, "sys") {
		return "system"
	}

	// Interface category
	if strings.Contains(objectNameLower, "if") {
		return "interface"
	}

	// IP category
	if strings.Contains(objectNameLower, "ip") {
		return "network"
	}

	// TCP category
	if strings.Contains(objectNameLower, "tcp") {
		return "network"
	}

	// UDP category
	if strings.Contains(objectNameLower, "udp") {
		return "network"
	}

	// Host resources category
	if strings.Contains(objectNameLower, "hr") {
		return "host"
	}

	// Storage category
	if strings.Contains(objectNameLower, "storage") {
		return "storage"
	}

	// Process category
	if strings.Contains(objectNameLower, "process") || strings.Contains(objectNameLower, "swrun") {
		return "software"
	}

	return "other"
}

// isCriticalOID determines if an OID is critical for device identification
func (omp *OfflineMIBProcessor) isCriticalOID(objectName string) bool {
	criticalOIDs := []string{
		"sysDescr", "sysObjectID", "sysUpTime", "sysName",
		"ifIndex", "ifDescr", "ifType", "ifPhysAddress",
		"hrStorageDescr", "hrStorageSize", "hrStorageUsed",
	}

	for _, critical := range criticalOIDs {
		if strings.Contains(strings.ToLower(objectName), strings.ToLower(critical)) {
			return true
		}
	}

	return false
}

// extractQuotedString extracts string between quotes
func extractQuotedString(line string) string {
	start := strings.Index(line, "\"")
	if start == -1 {
		return ""
	}

	end := strings.LastIndex(line, "\"")
	if end == -1 || end <= start {
		return ""
	}

	return line[start+1 : end]
}

// GetOIDTranslation retrieves OID translation by object name
func (omp *OfflineMIBProcessor) GetOIDTranslation(objectName string) *OIDTranslation {
	return omp.oidTranslations[objectName]
}

// GetAllOIDTranslations returns all OID translations
func (omp *OfflineMIBProcessor) GetAllOIDTranslations() map[string]*OIDTranslation {
	return omp.oidTranslations
}

// GetCompiledMIBs returns all compiled MIBs
func (omp *OfflineMIBProcessor) GetCompiledMIBs() map[string]*CompiledMIB {
	return omp.compiledMIBs
}

// GetErrors returns processing errors
func (omp *OfflineMIBProcessor) GetErrors() []string {
	return omp.errors
}

// GetStats returns processing statistics
func (omp *OfflineMIBProcessor) GetStats() map[string]interface{} {
	return map[string]interface{}{
		"total_files":      len(omp.mibFiles),
		"processed_files":  len(omp.processedFiles),
		"compiled_mibs":    len(omp.compiledMIBs),
		"oid_translations": len(omp.oidTranslations),
		"errors":           len(omp.errors),
		"vendors":          omp.getVendorStats(),
		"categories":       omp.getCategoryStats(),
	}
}

// getVendorStats returns vendor distribution statistics
func (omp *OfflineMIBProcessor) getVendorStats() map[string]int {
	stats := make(map[string]int)
	for _, mib := range omp.compiledMIBs {
		stats[mib.Vendor]++
	}
	return stats
}

// getCategoryStats returns category distribution statistics
func (omp *OfflineMIBProcessor) getCategoryStats() map[string]int {
	stats := make(map[string]int)
	for _, translation := range omp.oidTranslations {
		stats[translation.Category]++
	}
	return stats
}

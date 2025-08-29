package mib

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/matinshiralikhan/snmp-scanner/models"
	"gopkg.in/yaml.v3"
)

// MIBManager manages MIB files and OID translations.
type MIBManager struct {
	MIBDirectory    string
	CachePath       string
	OIDDatabasePath string
	Cache           *models.MIBCache
	OIDDatabase     *models.OIDDatabase
	Logger          Logger
}

// Logger interface for logging.
type Logger interface {
	Info(args ...interface{})
	Warn(args ...interface{})
	Error(args ...interface{})
	Debug(args ...interface{})
}

// NewMIBManager creates a new MIB manager.
func NewMIBManager(mibDir, cachePath, oidDBPath string, logger Logger) *MIBManager {
	return &MIBManager{
		MIBDirectory:    mibDir,
		CachePath:       cachePath,
		OIDDatabasePath: oidDBPath,
		Logger:          logger,
	}
}

// LoadMIBs loads and processes all MIB files in the MIB directory.
func (mm *MIBManager) LoadMIBs() error {
	mm.Logger.Info("Loading MIB files from:", mm.MIBDirectory)

	// Create MIB directory if it doesn't exist
	if err := os.MkdirAll(mm.MIBDirectory, 0755); err != nil {
		return fmt.Errorf("failed to create MIB directory: %v", err)
	}

	// Load OID database
	if err := mm.loadOIDDatabase(); err != nil {
		mm.Logger.Warn("Failed to load OID database:", err)
	}

	// Load existing cache
	if err := mm.loadCache(); err != nil {
		mm.Logger.Warn("Failed to load cache:", err)
	}

	// Process MIB files
	if err := mm.processMIBFiles(); err != nil {
		return fmt.Errorf("failed to process MIB files: %v", err)
	}

	// Save updated cache
	if err := mm.saveCache(); err != nil {
		mm.Logger.Warn("Failed to save cache:", err)
	}

	return nil
}

// loadOIDDatabase loads the comprehensive OID database from YAML.
func (mm *MIBManager) loadOIDDatabase() error {
	if mm.OIDDatabasePath == "" {
		return fmt.Errorf("OID database path not configured")
	}

	data, err := os.ReadFile(mm.OIDDatabasePath)
	if err != nil {
		return fmt.Errorf("failed to read OID database: %v", err)
	}

	var oidDB models.OIDDatabase
	if err := yaml.Unmarshal(data, &oidDB); err != nil {
		return fmt.Errorf("failed to parse OID database: %v", err)
	}

	mm.OIDDatabase = &oidDB
	mm.Logger.Info("Loaded OID database with", len(oidDB.Mappings), "mappings and", len(oidDB.CITypes), "CI types")
	return nil
}

// loadCache loads the MIB cache from file.
func (mm *MIBManager) loadCache() error {
	if mm.CachePath == "" {
		return fmt.Errorf("cache path not configured")
	}

	data, err := os.ReadFile(mm.CachePath)
	if err != nil {
		if os.IsNotExist(err) {
			mm.Cache = &models.MIBCache{
				LastUpdated: time.Now(),
				FileInfo:    make(map[string]models.MIBFileInfo),
				OIDDatabase: make(map[string]string),
			}
			return nil
		}
		return fmt.Errorf("failed to read cache: %v", err)
	}

	var cache models.MIBCache
	if err := yaml.Unmarshal(data, &cache); err != nil {
		return fmt.Errorf("failed to parse cache: %v", err)
	}

	mm.Cache = &cache
	return nil
}

// saveCache saves the MIB cache to file.
func (mm *MIBManager) saveCache() error {
	if mm.CachePath == "" {
		return fmt.Errorf("cache path not configured")
	}

	mm.Cache.LastUpdated = time.Now()

	data, err := yaml.Marshal(mm.Cache)
	if err != nil {
		return fmt.Errorf("failed to marshal cache: %v", err)
	}

	if err := os.WriteFile(mm.CachePath, data, 0644); err != nil {
		return fmt.Errorf("failed to write cache: %v", err)
	}

	return nil
}

// processMIBFiles processes all MIB files in the MIB directory.
func (mm *MIBManager) processMIBFiles() error {
	return filepath.WalkDir(mm.MIBDirectory, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".mib") {
			return nil
		}

		return mm.processFile(path)
	})
}

// processFile processes a single MIB file.
func (mm *MIBManager) processFile(path string) error {
	mm.Logger.Debug("Processing MIB file:", path)

	// Get file info
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("failed to get file info: %v", err)
	}

	// Calculate file hash
	hash, err := mm.calculateFileHash(path)
	if err != nil {
		return fmt.Errorf("failed to calculate file hash: %v", err)
	}

	// Check if file has changed
	if mm.isFileUnchanged(path, info.ModTime(), hash) {
		mm.Logger.Debug("File unchanged, skipping:", path)
		return nil
	}

	// Process file with snmptranslate
	if err := mm.processWithSNMPTranslate(path); err != nil {
		mm.Logger.Warn("Failed to process file with snmptranslate:", path, err)
		// Continue with other files
	}

	// Update cache
	mm.Cache.FileInfo[path] = models.MIBFileInfo{
		Path:         path,
		LastModified: info.ModTime(),
		Hash:         hash,
	}

	return nil
}

// calculateFileHash calculates SHA256 hash of a file.
func (mm *MIBManager) calculateFileHash(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	hash := sha256.Sum256(data)
	return fmt.Sprintf("%x", hash), nil
}

// isFileUnchanged checks if a file has changed since last processing.
func (mm *MIBManager) isFileUnchanged(path string, modTime time.Time, hash string) bool {
	if mm.Cache == nil || mm.Cache.FileInfo == nil {
		return false
	}

	fileInfo, exists := mm.Cache.FileInfo[path]
	if !exists {
		return false
	}

	return fileInfo.LastModified.Equal(modTime) && fileInfo.Hash == hash
}

// processWithSNMPTranslate processes a MIB file using snmptranslate.
func (mm *MIBManager) processWithSNMPTranslate(path string) error {
	// Check if snmptranslate is available
	if _, err := exec.LookPath("snmptranslate"); err != nil {
		mm.Logger.Warn("snmptranslate not found, skipping MIB processing for:", path)
		// On Windows, this is expected - just skip processing
		return nil
	}

	// Set MIB directory for snmptranslate
	env := os.Environ()
	env = append(env, fmt.Sprintf("MIBDIRS=%s", mm.MIBDirectory))

	// Run snmptranslate to get OID information
	cmd := exec.Command("snmptranslate", "-Td", "-m", filepath.Base(path))
	cmd.Env = env
	cmd.Dir = filepath.Dir(path)

	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("snmptranslate failed: %v", err)
	}

	// Parse output and update OID database
	if err := mm.parseSNMPTranslateOutput(output); err != nil {
		mm.Logger.Warn("Failed to parse snmptranslate output:", err)
	}

	return nil
}

// parseSNMPTranslateOutput parses the output from snmptranslate.
func (mm *MIBManager) parseSNMPTranslateOutput(output []byte) error {
	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		// Look for OID definitions
		if strings.Contains(line, "OBJECT IDENTIFIER") {
			if err := mm.parseOIDDefinition(line); err != nil {
				mm.Logger.Debug("Failed to parse OID definition:", line, err)
			}
		}
	}

	return nil
}

// parseOIDDefinition parses an OID definition line.
func (mm *MIBManager) parseOIDDefinition(line string) error {
	// Simple parsing - look for OID patterns
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return fmt.Errorf("invalid OID definition format")
	}

	// Extract OID name and try to find its value
	name := parts[0]

	// Use snmptranslate to get the actual OID value
	oid, err := mm.getOIDByName(name)
	if err != nil {
		return err
	}

	// Add to cache if not already present
	if mm.Cache != nil && mm.Cache.OIDDatabase != nil {
		mm.Cache.OIDDatabase[name] = oid
	}

	return nil
}

// getOIDByName gets the OID value for a given name using snmptranslate.
func (mm *MIBManager) getOIDByName(name string) (string, error) {
	env := os.Environ()
	env = append(env, fmt.Sprintf("MIBDIRS=%s", mm.MIBDirectory))

	cmd := exec.Command("snmptranslate", "-On", name)
	cmd.Env = env

	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get OID for %s: %v", name, err)
	}

	return strings.TrimSpace(string(output)), nil
}

// GetOIDName gets the human-readable name for an OID.
func (mm *MIBManager) GetOIDName(oid string) string {
	// First check the comprehensive OID database
	if mm.OIDDatabase != nil && mm.OIDDatabase.Mappings != nil {
		if mapping, exists := mm.OIDDatabase.Mappings[oid]; exists {
			return mapping.Name
		}
	}

	// Then check the cache
	if mm.Cache != nil && mm.Cache.OIDDatabase != nil {
		for name, cachedOID := range mm.Cache.OIDDatabase {
			if cachedOID == oid {
				return name
			}
		}
	}

	// Try to get from snmptranslate if available
	if name, err := mm.getNameByOID(oid); err == nil {
		return name
	}

	// Fallback to common OID names
	return mm.getCommonOIDName(oid)
}

// getCommonOIDName provides common OID names as a fallback
func (mm *MIBManager) getCommonOIDName(oid string) string {
	commonOIDs := map[string]string{
		".1.3.6.1.2.1.1.1.0":    "sysDescr",
		".1.3.6.1.2.1.1.2.0":    "sysObjectID",
		".1.3.6.1.2.1.1.3.0":    "sysUpTime",
		".1.3.6.1.2.1.1.4.0":    "sysContact",
		".1.3.6.1.2.1.1.5.0":    "sysName",
		".1.3.6.1.2.1.1.6.0":    "sysLocation",
		".1.3.6.1.2.1.2.2.1.1":  "ifIndex",
		".1.3.6.1.2.1.2.2.1.2":  "ifDescr",
		".1.3.6.1.2.1.2.2.1.3":  "ifType",
		".1.3.6.1.2.1.2.2.1.4":  "ifMtu",
		".1.3.6.1.2.1.2.2.1.5":  "ifSpeed",
		".1.3.6.1.2.1.2.2.1.6":  "ifPhysAddress",
		".1.3.6.1.2.1.2.2.1.7":  "ifAdminStatus",
		".1.3.6.1.2.1.2.2.1.8":  "ifOperStatus",
		".1.3.6.1.2.1.4.1.0":    "ipForwarding",
		".1.3.6.1.2.1.4.20.1.1": "ipAdEntAddr",
		".1.3.6.1.2.1.4.20.1.2": "ipAdEntIfIndex",
		".1.3.6.1.2.1.4.20.1.3": "ipAdEntNetMask",
	}

	if name, exists := commonOIDs[oid]; exists {
		return name
	}

	return oid
}

// getNameByOID gets the name for an OID using snmptranslate.
func (mm *MIBManager) getNameByOID(oid string) (string, error) {
	// Check if snmptranslate is available
	if _, err := exec.LookPath("snmptranslate"); err != nil {
		return "", fmt.Errorf("snmptranslate not available")
	}

	env := os.Environ()
	env = append(env, fmt.Sprintf("MIBDIRS=%s", mm.MIBDirectory))

	cmd := exec.Command("snmptranslate", "-Of", oid)
	cmd.Env = env

	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to get name for OID %s: %v", oid, err)
	}

	name := strings.TrimSpace(string(output))

	// Cache the result
	if mm.Cache != nil && mm.Cache.OIDDatabase != nil {
		mm.Cache.OIDDatabase[name] = oid
	}

	return name, nil
}

// GetOIDMapping gets the complete mapping information for an OID.
func (mm *MIBManager) GetOIDMapping(oid string) *models.OIDMapping {
	if mm.OIDDatabase != nil && mm.OIDDatabase.Mappings != nil {
		if mapping, exists := mm.OIDDatabase.Mappings[oid]; exists {
			return &mapping
		}
	}
	return nil
}

// GetOIDsByCategory gets all OIDs in a specific category.
func (mm *MIBManager) GetOIDsByCategory(category string) []string {
	var oids []string

	if mm.OIDDatabase != nil && mm.OIDDatabase.Mappings != nil {
		for oid, mapping := range mm.OIDDatabase.Mappings {
			if mapping.Category == category {
				oids = append(oids, oid)
			}
		}
	}

	return oids
}

// GetCIType gets the CI type information for a device.
func (mm *MIBManager) GetCIType(deviceInfo *models.DeviceInfo) string {
	if mm.OIDDatabase == nil || mm.OIDDatabase.CITypes == nil {
		// Fallback to basic CI type detection
		return mm.basicCITypeDetection(deviceInfo)
	}

	var bestMatch *models.CIType
	var bestScore int

	for _, ciType := range mm.OIDDatabase.CITypes {
		score := mm.calculateCITypeScore(ciType, deviceInfo)
		if score > bestScore {
			bestScore = score
			bestMatch = &ciType
		}
	}

	if bestMatch != nil && bestScore > 0 {
		return bestMatch.Name
	}

	return "Unknown"
}

// basicCITypeDetection provides basic CI type detection when the full database is not available
func (mm *MIBManager) basicCITypeDetection(deviceInfo *models.DeviceInfo) string {
	if deviceInfo.SysDescr == "" {
		return "Unknown"
	}

	descLower := strings.ToLower(deviceInfo.SysDescr)

	// Basic keyword-based detection
	if strings.Contains(descLower, "router") || strings.Contains(descLower, "cisco") ||
		strings.Contains(descLower, "juniper") || strings.Contains(descLower, "huawei") {
		return "Router"
	}

	if strings.Contains(descLower, "switch") || strings.Contains(descLower, "catalyst") ||
		strings.Contains(descLower, "nexus") || strings.Contains(descLower, "procurve") {
		return "Switch"
	}

	if strings.Contains(descLower, "firewall") || strings.Contains(descLower, "palo alto") ||
		strings.Contains(descLower, "checkpoint") || strings.Contains(descLower, "fortinet") {
		return "Firewall"
	}

	if strings.Contains(descLower, "linux") || strings.Contains(descLower, "ubuntu") ||
		strings.Contains(descLower, "centos") || strings.Contains(descLower, "redhat") {
		return "Linux Server"
	}

	if strings.Contains(descLower, "windows") || strings.Contains(descLower, "microsoft") {
		if strings.Contains(descLower, "server") {
			return "Windows Server"
		}
		return "Windows Client"
	}

	if strings.Contains(descLower, "printer") || strings.Contains(descLower, "hp") ||
		strings.Contains(descLower, "canon") || strings.Contains(descLower, "epson") {
		return "Network Printer"
	}

	if strings.Contains(descLower, "camera") || strings.Contains(descLower, "ipcam") ||
		strings.Contains(descLower, "dvr") || strings.Contains(descLower, "nvr") {
		return "Network Camera"
	}

	return "Unknown"
}

// calculateCITypeScore calculates a score for how well a CI type matches a device.
func (mm *MIBManager) calculateCITypeScore(ciType models.CIType, deviceInfo *models.DeviceInfo) int {
	score := 0

	// Check OID patterns
	for _, oidPattern := range ciType.OIDPatterns {
		if _, exists := deviceInfo.OIDValues[oidPattern]; exists {
			score += 20
		}
	}

	// Check keywords in system description
	if deviceInfo.SysDescr != "" {
		descLower := strings.ToLower(deviceInfo.SysDescr)
		for _, keyword := range ciType.Keywords {
			if strings.Contains(descLower, strings.ToLower(keyword)) {
				score += 15
			}
		}
	}

	// Check system name
	if deviceInfo.SysName != "" {
		nameLower := strings.ToLower(deviceInfo.SysName)
		for _, keyword := range ciType.Keywords {
			if strings.Contains(nameLower, strings.ToLower(keyword)) {
				score += 10
			}
		}
	}

	// Check system object ID
	if deviceInfo.SysObjectID != "" {
		objIDLower := strings.ToLower(deviceInfo.SysObjectID)
		for _, keyword := range ciType.Keywords {
			if strings.Contains(objIDLower, strings.ToLower(keyword)) {
				score += 5
			}
		}
	}

	// Apply priority multiplier
	score = score * ciType.Priority / 100

	return score
}

// GetCriticalOIDs gets all critical OIDs from the database.
func (mm *MIBManager) GetCriticalOIDs() []string {
	var criticalOIDs []string

	if mm.OIDDatabase != nil && mm.OIDDatabase.Mappings != nil {
		for oid, mapping := range mm.OIDDatabase.Mappings {
			if mapping.Critical {
				criticalOIDs = append(criticalOIDs, oid)
			}
		}
	}

	// If no critical OIDs found, provide fallback
	if len(criticalOIDs) == 0 {
		criticalOIDs = []string{
			".1.3.6.1.2.1.1.1.0",    // sysDescr
			".1.3.6.1.2.1.1.2.0",    // sysObjectID
			".1.3.6.1.2.1.1.3.0",    // sysUpTime
			".1.3.6.1.2.1.1.4.0",    // sysContact
			".1.3.6.1.2.1.1.5.0",    // sysName
			".1.3.6.1.2.1.1.6.0",    // sysLocation
			".1.3.6.1.2.1.2.2.1.1",  // ifIndex
			".1.3.6.1.2.1.2.2.1.2",  // ifDescr
			".1.3.6.1.2.1.2.2.1.6",  // ifPhysAddress (MAC)
			".1.3.6.1.2.1.2.2.1.8",  // ifOperStatus
			".1.3.6.1.2.1.4.1.0",    // ipForwarding
			".1.3.6.1.2.1.4.20.1.1", // ipAdEntAddr
		}
	}

	return criticalOIDs
}

// ExportOIDDatabase exports the OID database to various formats.
func (mm *MIBManager) ExportOIDDatabase(format, path string) error {
	if mm.OIDDatabase == nil {
		return fmt.Errorf("OID database not loaded")
	}

	var data []byte
	var err error

	switch strings.ToLower(format) {
	case "json":
		data, err = json.MarshalIndent(mm.OIDDatabase, "", "  ")
	case "yaml":
		data, err = yaml.Marshal(mm.OIDDatabase)
	default:
		return fmt.Errorf("unsupported format: %s", format)
	}

	if err != nil {
		return fmt.Errorf("failed to marshal OID database: %v", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write OID database: %v", err)
	}

	return nil
}

// GetDatabaseStats returns statistics about the OID database.
func (mm *MIBManager) GetDatabaseStats() map[string]interface{} {
	stats := make(map[string]interface{})

	if mm.OIDDatabase != nil {
		stats["total_mappings"] = len(mm.OIDDatabase.Mappings)
		stats["total_ci_types"] = len(mm.OIDDatabase.CITypes)
		stats["total_categories"] = len(mm.OIDDatabase.Categories)

		// Count mappings by category
		categoryCounts := make(map[string]int)
		for _, mapping := range mm.OIDDatabase.Mappings {
			categoryCounts[mapping.Category]++
		}
		stats["mappings_by_category"] = categoryCounts

		// Count critical OIDs
		criticalCount := 0
		for _, mapping := range mm.OIDDatabase.Mappings {
			if mapping.Critical {
				criticalCount++
			}
		}
		stats["critical_oids"] = criticalCount
	} else {
		// Provide fallback statistics when database is not available
		stats["total_mappings"] = 0
		stats["total_ci_types"] = 0
		stats["total_categories"] = 0
		stats["critical_oids"] = 12 // Fallback critical OIDs count
		stats["status"] = "fallback_mode"
		stats["note"] = "Using fallback OID mappings and CI type detection"
	}

	if mm.Cache != nil {
		stats["cached_files"] = len(mm.Cache.FileInfo)
		stats["cached_oids"] = len(mm.Cache.OIDDatabase)
		stats["cache_last_updated"] = mm.Cache.LastUpdated
	} else {
		stats["cached_files"] = 0
		stats["cached_oids"] = 0
		stats["cache_status"] = "not_available"
	}

	return stats
}

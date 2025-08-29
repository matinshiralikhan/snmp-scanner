# SNMP Scanner - Comprehensive Network Device Discovery

A high-performance, enterprise-grade SNMP scanner for comprehensive network device discovery, monitoring, and configuration item (CI) type detection.

## 🚀 Key Features

### 🔍 **Comprehensive Device Discovery**
- **Network Devices**: Routers, Switches, Firewalls, Load Balancers
- **Servers**: Linux, Windows, VMware, Physical, Virtual
- **Peripherals**: Printers, Cameras, UPS, Storage Devices
- **Vendor Support**: Cisco, Juniper, HP, Dell, VMware, Microsoft

### 📊 **Advanced OID Mapping Database**
- **500+ Standard OIDs** with human-readable names
- **Category-based organization** (system, interface, network, security, etc.)
- **Field mapping** for automatic data extraction
- **Critical OID identification** for essential monitoring
- **Vendor-specific OID support** for enhanced device recognition

### 🎯 **Intelligent CI Type Detection**
- **Multi-factor analysis** using OID patterns, keywords, and device characteristics
- **Confidence scoring** for accurate device classification
- **Priority-based rules** for complex device identification
- **Automatic vendor detection** from device responses

### ⚡ **High Performance Architecture**
- **Concurrent device scanning** with configurable worker pools
- **MIB caching system** for faster subsequent scans
- **Connection pooling** for efficient SNMP communication
- **Memory optimization** with garbage collection control

### 🔧 **Flexible Configuration**
- **YAML-based configuration** for easy management
- **Environment-specific settings** (dev, staging, production)
- **Network segmentation** with community string management
- **Customizable OID groups** for different scan types

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   YAML Config   │    │   OID Database  │    │   MIB Manager   │
│                 │    │                 │    │                 │
│ • Scanner       │    │ • 500+ OIDs     │    │ • MIB Loading   │
│ • Devices       │    │ • Categories    │    │ • Caching       │
│ • OID Groups    │    │ • Field Maps    │    │ • Translation   │
│ • CI Detection  │    │ • CI Types      │    │ • Validation    │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                       │                       │
         ▼                       ▼                       ▼
┌─────────────────────────────────────────────────────────────────┐
│                    SNMP Scanner Engine                         │
│                                                                 │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐            │
│  │   Scanner   │  │   Device    │  │   Output    │            │
│  │   Workers   │  │   Manager   │  │  Generator  │            │
│  └─────────────┘  └─────────────┘  └─────────────┘            │
└─────────────────────────────────────────────────────────────────┘
```

## 📁 Project Structure

```
snmp-scanner/
├── config.yaml                 # Main configuration file
├── main.go                     # Application entry point
├── go.mod                      # Go module dependencies
├── README.md                   # This file
├── config/                     # Configuration management
│   └── config.go              # Configuration structures and validation
├── models/                     # Data models
│   └── models.go              # Device info, OID mappings, CI types
├── mib/                        # MIB management
│   ├── mib.go                 # MIB manager and OID database
│   ├── oid_database.yaml      # Comprehensive OID mappings
│   └── ci_detection.go        # CI type detection logic
├── snmp/                       # SNMP scanning engine
│   └── scanner.go             # SNMP device scanner
├── logging/                    # Logging system
│   └── logger.go              # Structured logging
├── errors/                     # Error handling
│   └── errors.go              # Custom error types
└── mibs/                       # MIB files directory
    └── example.mib            # Example MIB file
```

## 🚀 Quick Start

### 1. **Installation**

```bash
# Clone the repository
git clone https://github.com/matinshiralikhan/snmp-scanner.git
cd snmp-scanner

# Install dependencies
go mod tidy

# Build the scanner
go build -o snmp-scanner .
```

### 2. **Configuration**

Edit `config.yaml` to configure your network:

```yaml
scanner:
  max_workers: 10
  max_device_workers: 5
  output_format: "yaml"
  output_path: "scan_results.yaml"

devices:
  - ip: "192.168.1.1"
    community: "public"
    port: 161
    timeout_seconds: 5
    snmp_version: "2c"
    description: "Main Router"
    tags: ["core", "router"]
```

### 3. **Run Scanner**

```bash
# Run with default configuration
./snmp-scanner

# Run with custom config
./snmp-scanner -config custom_config.yaml
```

## 📊 OID Database Features

### **Comprehensive Coverage**
- **System Information**: Device description, uptime, contact, location
- **Interface Details**: MAC addresses, speeds, status, VLANs
- **Network Configuration**: IP addresses, routing tables, ARP
- **Performance Metrics**: Traffic counters, error rates, utilization
- **Security Information**: Connection states, access control
- **Environmental Data**: Temperature, power, sensors

### **Smart Field Mapping**
```yaml
".1.3.6.1.2.1.2.2.1.6":  # Interface MAC Address
  name: "ifPhysAddress"
  description: "Interface Physical Address (MAC)"
  category: "interface"
  field: "mac_address"
  data_type: "string"
  critical: true
```

### **Category Organization**
- **system**: Basic device information
- **interface**: Network interfaces
- **network**: IP and routing
- **security**: Security and access control
- **performance**: Performance metrics
- **vendor_***: Vendor-specific information
- **os_***: Operating system details

## 🎯 CI Type Detection

### **Detection Methods**
1. **OID Pattern Matching**: Check for device-specific OIDs
2. **Keyword Analysis**: Analyze system descriptions and names
3. **Vendor Detection**: Identify manufacturer from responses
4. **Priority Scoring**: Apply confidence-based classification

### **Supported CI Types**
- **Router** (Priority: 90)
- **Switch** (Priority: 85)
- **Firewall** (Priority: 80)
- **Linux Server** (Priority: 75)
- **Windows Server** (Priority: 70)
- **Network Printer** (Priority: 60)
- **Load Balancer** (Priority: 50)

### **Detection Example**
```yaml
"Router":
  name: "Router"
  description: "Network router device"
  priority: 90
  categories: ["network", "routing"]
  oid_patterns: [".1.3.6.1.2.1.4.1.0"]
  keywords: ["router", "cisco", "juniper", "huawei"]
  exclude_keywords: ["switch", "hub", "bridge"]
```

## ⚙️ Configuration Options

### **Scanner Configuration**
```yaml
scanner:
  max_workers: 10              # Maximum concurrent workers
  max_device_workers: 5        # Workers per device
  scan_timeout: 30             # Scan timeout in seconds
  connection_timeout: 5        # SNMP connection timeout
  retry_count: 3               # Retry attempts
  bulk_walk_size: 10           # SNMP bulk walk size
```

### **Performance Tuning**
```yaml
performance:
  connection_pool:
    max_connections: 100       # Maximum connections
    max_idle_connections: 10   # Idle connections
    connection_lifetime: 300   # Connection lifetime
  snmp:
    use_bulk_walk: true        # Enable bulk operations
    timeout_multiplier: 1.5    # Timeout multiplier
```

### **Output Configuration**
```yaml
output:
  file:
    enabled: true
    path: "scan_results.yaml"
    format: "yaml"
    include_timestamp: true
  console:
    enabled: true
    verbose: false
    show_progress: true
```

## 📈 Performance Features

### **Concurrency Control**
- **Worker Pool Management**: Configurable worker counts
- **Connection Pooling**: Efficient SNMP connection reuse
- **Memory Management**: Controlled garbage collection
- **Resource Limits**: Configurable memory and CPU limits

### **Caching System**
- **MIB Cache**: Persistent MIB file caching
- **OID Cache**: In-memory OID translation cache
- **Connection Cache**: SNMP connection pooling
- **Result Cache**: Optional scan result caching

### **Optimization Features**
- **Bulk SNMP Operations**: Reduce network round trips
- **Selective OID Scanning**: Focus on critical OIDs
- **Parallel Processing**: Concurrent device scanning
- **Efficient Data Structures**: Optimized memory usage

## 🔒 Security Features

### **Network Security**
- **IP Filtering**: Allow/block specific networks
- **Community String Management**: Secure SNMP access
- **Scan Duration Limits**: Prevent long-running scans
- **Access Control**: Network-based access restrictions

### **SNMP Security**
- **Community String Validation**: Secure credential management
- **Network Segmentation**: Isolated community strings
- **Timeout Controls**: Prevent hanging connections
- **Error Handling**: Secure error information

## 📊 Output Formats

### **YAML Output** (Default)
```yaml
scan_info:
  timestamp: "2024-01-01T12:00:00Z"
  total_devices: 5
  successful: 4
  errors: 1
  scanner_version: "1.0.0"

devices:
  - ci_type: "Router"
    device_ip: "192.168.1.1"
    sys_descr: "Cisco Router"
    sys_name: "ROUTER-01"
    interfaces:
      - index: 1
        description: "GigabitEthernet0/0"
        mac_address: "00:11:22:33:44:55"
        oper_status: "up"
```

### **JSON Output**
```json
{
  "scan_info": {
    "timestamp": "2024-01-01T12:00:00Z",
    "total_devices": 5,
    "successful": 4,
    "errors": 1
  },
  "devices": [...]
}
```

### **CSV Export**
```csv
ci_type,device_ip,sys_descr,sys_name,mac_address,oper_status
Router,192.168.1.1,Cisco Router,ROUTER-01,00:11:22:33:44:55,up
Switch,192.168.1.10,HP Switch,SWITCH-01,AA:BB:CC:DD:EE:FF,up
```

## 🛠️ Development

### **Building from Source**
```bash
# Build for current platform
go build -o snmp-scanner .

# Build for specific platforms
GOOS=linux GOARCH=amd64 go build -o snmp-scanner-linux .
GOOS=windows GOARCH=amd64 go build -o snmp-scanner.exe .
```

### **Running Tests**
```bash
# Run all tests
go test ./...

# Run with coverage
go test -cover ./...

# Run specific package tests
go test ./config/
go test ./mib/
go test ./snmp/
```

### **Code Quality**
```bash
# Format code
go fmt ./...

# Run linter
golangci-lint run

# Check for security issues
gosec ./...
```

## 📚 API Reference

### **Core Functions**
- `config.LoadConfig(path string)`: Load YAML configuration
- `mib.NewMIBManager(...)`: Create MIB manager instance
- `mibManager.LoadMIBs()`: Load and process MIB files
- `mibManager.GetCIType(deviceInfo)`: Detect device CI type
- `snmp.ScanDevice(...)`: Scan individual device

### **Data Models**
- `models.DeviceConfig`: Device configuration
- `models.DeviceInfo`: Device scan results
- `models.OIDMapping`: OID to field mapping
- `models.CIType`: Configuration item type definition

## 🤝 Contributing

### **Development Setup**
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

### **Code Standards**
- Follow Go coding standards
- Add comprehensive tests
- Update documentation
- Use meaningful commit messages

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🆘 Support

### **Documentation**
- [Configuration Guide](docs/configuration.md)
- [API Reference](docs/api.md)
- [Performance Tuning](docs/performance.md)
- [Troubleshooting](docs/troubleshooting.md)

### **Community**
- [Issues](https://github.com/matinshiralikhan/snmp-scanner/issues)
- [Discussions](https://github.com/matinshiralikhan/snmp-scanner/discussions)
- [Wiki](https://github.com/matinshiralikhan/snmp-scanner/wiki)

---

**Built with ❤️ for network administrators and DevOps engineers**

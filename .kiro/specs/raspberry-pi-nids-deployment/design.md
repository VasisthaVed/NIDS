# Design Document

## Overview

This design document outlines the technical architecture for adapting the existing Network Intrusion Detection System (NIDS) for Raspberry Pi deployment with integrated AdGuard Home DNS filtering capabilities. The solution transforms a high-performance network security system into a compact, low-power appliance suitable for home and small office environments.

## Architecture

### System Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    Raspberry Pi NIDS Architecture               │
├─────────────────────────────────────────────────────────────────┤
│  Web Dashboard (Port 8501)                                     │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐ │
│  │   Streamlit     │  │   AdGuard Web   │  │   System Stats  │ │
│  │   Dashboard     │  │   Interface     │  │   Monitoring    │ │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘ │
├─────────────────────────────────────────────────────────────────┤
│  Application Layer                                              │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐ │
│  │   NIDS Core     │  │   AdGuard       │  │   Integration   │ │
│  │   Engine        │◄─┤   Home DNS      │◄─┤   Layer         │ │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘ │
├─────────────────────────────────────────────────────────────────┤
│  Processing Layer                                               │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐ │
│  │   Packet        │  │   Threat        │  │   Feature       │ │
│  │   Capture       │─►│   Detection     │◄─┤   Extraction    │ │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘ │
├─────────────────────────────────────────────────────────────────┤
│  Data Layer                                                     │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐ │
│  │   ML Models     │  │   Config Files  │  │   Log Storage   │ │
│  │   (XGBoost)     │  │   (YAML/JSON)   │  │   (SQLite)      │ │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘ │
├─────────────────────────────────────────────────────────────────┤
│  Network Layer                                                  │
│  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐ │
│  │   eth0/wlan0    │  │   DNS Server    │  │   Raw Sockets   │ │
│  │   Interface     │◄─┤   (Port 53)     │◄─┤   (Promiscuous) │ │
│  └─────────────────┘  └─────────────────┘  └─────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
```

### Deployment Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Network Deployment Topology                  │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Internet ◄──► Router ◄──► Raspberry Pi NIDS ◄──► Local Devices│
│                    │              │                      │      │
│                    │              ▼                      │      │
│                    │        ┌─────────────┐              │      │
│                    │        │  AdGuard    │              │      │
│                    │        │  DNS Filter │              │      │
│                    │        └─────────────┘              │      │
│                    │              │                      │      │
│                    │              ▼                      │      │
│                    │        ┌─────────────┐              │      │
│                    │        │    NIDS     │              │      │
│                    │        │  Monitoring │              │      │
│                    │        └─────────────┘              │      │
│                    │                                     │      │
│                    └─────────────────────────────────────┘      │
│                                                                 │
│  Traffic Flow:                                                  │
│  1. All network traffic passes through Pi                      │
│  2. DNS queries filtered by AdGuard                            │
│  3. Network packets analyzed by NIDS                           │
│  4. Threats detected and logged                                │
│  5. Dashboard provides unified view                            │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## Components and Interfaces

### Core Components

#### 1. NIDS Engine (`src/main.py`)
**Purpose**: Main orchestration component that coordinates all NIDS operations
**Interfaces**:
- Input: Command line arguments, configuration files
- Output: System logs, threat alerts, statistics
- Dependencies: All other NIDS components

**Key Functions**:
```python
def main():
    # Parse command line arguments
    # Load configuration
    # Initialize components (PacketCapture, ThreatDetector, NetworkMonitor)
    # Start monitoring threads
    # Handle graceful shutdown
```

#### 2. Packet Capture (`src/packet_capture.py`)
**Purpose**: Network packet interception and preprocessing
**Interfaces**:
- Input: Raw network packets from interface
- Output: Structured packet information to processing queue
- Dependencies: Scapy, psutil, threading

**ARM Optimizations**:
- Reduced memory footprint for packet buffers
- Efficient interface detection for Pi hardware
- Graceful fallback to mock mode for testing

#### 3. Threat Detection (`src/threat_detector.py`)
**Purpose**: ML-based and rule-based threat analysis
**Interfaces**:
- Input: Packet features, AdGuard correlation data
- Output: Threat scores, classifications, alerts
- Dependencies: XGBoost, scikit-learn, numpy

**Detection Pipeline**:
```python
def detect_threat(packet_info):
    # Extract network features
    # Apply ML model (XGBoost)
    # Apply rule-based detection
    # Correlate with AdGuard data
    # Generate threat score and classification
```

#### 4. Network Monitor (`src/network_monitor.py`)
**Purpose**: System coordination and statistics management
**Interfaces**:
- Input: Packet information, system metrics
- Output: Aggregated statistics, performance metrics
- Dependencies: All core components

#### 5. Web Dashboard (`src/dashboard.py`)
**Purpose**: Real-time monitoring interface
**Interfaces**:
- Input: System statistics, threat data, configuration
- Output: Web interface (Streamlit), user interactions
- Dependencies: Streamlit, plotly, pandas

**Mobile-Responsive Design**:
- Optimized for tablet/phone access
- Real-time updates without page refresh
- Simplified threat visualization

#### 6. AdGuard Integration (`src/adguard_integration.py`)
**Purpose**: DNS filtering correlation and enhanced threat detection
**Interfaces**:
- Input: AdGuard Home API, DNS query logs
- Output: Enhanced threat scores, domain correlations
- Dependencies: requests, json

### Interface Specifications

#### Network Interface
```yaml
Interface: eth0/wlan0
Mode: Promiscuous (for packet capture)
Protocols: TCP, UDP, ICMP
Capture Filter: Configurable (default: all traffic)
Buffer Size: 64MB (optimized for Pi memory)
```

#### AdGuard API Interface
```python
class AdGuardAPI:
    def get_query_log(limit=100) -> List[Dict]
    def get_blocked_domains(hours=24) -> List[str]
    def add_to_blocklist(domain: str) -> bool
    def get_stats() -> Dict
    def correlate_with_traffic(packet_info) -> Dict
```

#### Configuration Interface
```yaml
# /etc/nids/config.yaml
network:
  interface: "eth0"
  capture_timeout: 1
  max_packets: 1000

ml_model:
  detection_threshold: 0.85
  model_path: "/opt/nids/models/nids_model.pkl"

adguard:
  enabled: true
  url: "http://localhost:3000"
  correlation_enabled: true
  auto_block_threats: false

logging:
  level: "INFO"
  file_path: "/var/log/nids/nids.log"
  max_size: "100MB"
  backup_count: 5
```

## Data Models

### Packet Information Model
```python
@dataclass
class PacketInfo:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str  # TCP, UDP, ICMP
    length: int
    flags: Optional[str]  # TCP flags
    payload_length: int
    payload_entropy: float
```

### Threat Detection Result Model
```python
@dataclass
class ThreatResult:
    is_threat: bool
    threat_score: float  # 0.0 to 1.0
    threat_type: str  # "Port Scan", "DDoS", "Malware", etc.
    confidence: float
    details: str
    timestamp: float
    src_ip: str
    dst_ip: str
    adguard_correlation: Optional[Dict]
```

### AdGuard Correlation Model
```python
@dataclass
class AdGuardCorrelation:
    dns_blocked: bool
    blocked_domain: Optional[str]
    threat_level_increase: float
    query_timestamp: Optional[float]
    block_reason: Optional[str]
```

### System Statistics Model
```python
@dataclass
class SystemStats:
    uptime: float
    packets_processed: int
    bytes_processed: int
    threats_detected: int
    packets_per_second: float
    memory_usage: float
    cpu_usage: float
    disk_usage: float
    active_connections: int
    adguard_blocks_today: int
```

## Error Handling

### Error Categories and Strategies

#### 1. Network Interface Errors
**Scenarios**: Interface down, permission denied, no packets
**Strategy**: 
- Auto-detect alternative interfaces
- Graceful fallback to mock mode
- Retry with exponential backoff
- User notification via dashboard

#### 2. ML Model Errors
**Scenarios**: Model file corruption, incompatible versions, memory issues
**Strategy**:
- Fallback to rule-based detection
- Model validation on startup
- Graceful degradation with user notification
- Automatic model reloading

#### 3. AdGuard Integration Errors
**Scenarios**: AdGuard service down, authentication failure, API changes
**Strategy**:
- Continue NIDS operation without AdGuard
- Retry connection periodically
- Cache last known good configuration
- Clear error reporting

#### 4. Resource Exhaustion
**Scenarios**: Low memory, disk full, high CPU usage
**Strategy**:
- Automatic log rotation
- Memory usage monitoring and cleanup
- Packet processing throttling
- Emergency shutdown procedures

#### 5. Configuration Errors
**Scenarios**: Invalid YAML, missing files, permission issues
**Strategy**:
- Configuration validation on startup
- Default fallback configurations
- Detailed error messages
- Configuration repair suggestions

### Error Recovery Mechanisms

```python
class ErrorHandler:
    def handle_network_error(self, error):
        # Log error details
        # Attempt interface recovery
        # Switch to backup interface if available
        # Notify user via dashboard
        
    def handle_ml_error(self, error):
        # Disable ML detection temporarily
        # Continue with rule-based detection
        # Attempt model reload
        # Log degraded operation mode
        
    def handle_resource_error(self, error):
        # Reduce processing load
        # Clean up temporary files
        # Restart services if necessary
        # Alert administrator
```

## Testing Strategy

### Unit Testing
**Scope**: Individual component functionality
**Tools**: pytest, unittest
**Coverage**: >90% code coverage target

**Test Categories**:
- Packet parsing and feature extraction
- Threat detection algorithms
- Configuration loading and validation
- AdGuard API integration
- Error handling and recovery

### Integration Testing
**Scope**: Component interaction and data flow
**Tools**: pytest, mock network traffic
**Coverage**: End-to-end workflows

**Test Scenarios**:
- Packet capture → Feature extraction → Threat detection
- AdGuard correlation with network traffic
- Dashboard data display and updates
- Service startup and shutdown procedures

### Performance Testing
**Scope**: Resource usage and throughput
**Tools**: Custom benchmarking scripts
**Metrics**: Packets/second, memory usage, CPU utilization

**Test Conditions**:
- Normal traffic load (100 packets/second)
- High traffic load (1000+ packets/second)
- Memory-constrained environment (2GB RAM)
- Extended operation (24+ hours)

### Hardware Testing
**Scope**: Raspberry Pi specific functionality
**Hardware**: Pi 3B+, Pi 4B (2GB, 4GB, 8GB variants)
**Test Cases**:
- Interface detection and packet capture
- ML model performance on ARM
- Temperature and thermal throttling
- SD card I/O performance

### Security Testing
**Scope**: System security and vulnerability assessment
**Tools**: nmap, custom attack simulation
**Test Cases**:
- Detection of port scans
- DDoS attack recognition
- False positive rates
- Evasion technique resistance

### Deployment Testing
**Scope**: Installation and configuration procedures
**Environment**: Fresh Raspberry Pi OS installations
**Test Cases**:
- Automated installation script
- Service configuration and startup
- AdGuard integration setup
- Dashboard accessibility

## Performance Considerations

### Memory Optimization
- **Packet Buffer Management**: Circular buffers with configurable size
- **Model Loading**: Lazy loading of ML models to reduce startup memory
- **Log Rotation**: Automatic cleanup to prevent disk exhaustion
- **Feature Caching**: Efficient feature vector storage and reuse

### CPU Optimization
- **Multi-threading**: Separate threads for capture, processing, and analysis
- **ARM-Specific Libraries**: Use ARM-optimized versions of numpy, scikit-learn
- **Processing Throttling**: Dynamic adjustment based on system load
- **Efficient Algorithms**: Optimized rule-based detection for common cases

### Network Optimization
- **Interface Selection**: Automatic detection of most active interface
- **Capture Filtering**: BPF filters to reduce irrelevant packet processing
- **Batch Processing**: Process packets in batches for efficiency
- **Connection Tracking**: Efficient state management for active connections

### Storage Optimization
- **SQLite Database**: Lightweight database for logs and statistics
- **Compressed Logs**: Automatic compression of historical data
- **Configurable Retention**: User-defined log retention policies
- **Efficient Indexing**: Optimized database queries for dashboard

## Deployment Strategy

### Installation Process
1. **System Preparation**: Update Raspberry Pi OS, install dependencies
2. **User Creation**: Create dedicated `nids` user for security
3. **File Installation**: Copy NIDS files to `/opt/nids`
4. **Service Configuration**: Set up systemd services for auto-start
5. **Network Configuration**: Configure network interfaces and permissions
6. **AdGuard Integration**: Optional AdGuard Home installation and setup
7. **Testing and Validation**: Verify all components are working correctly

### Service Management
```bash
# Systemd service files
/etc/systemd/system/pi-nids.service          # Main NIDS service
/etc/systemd/system/pi-nids-dashboard.service # Web dashboard service

# Configuration files
/etc/nids/config.yaml                        # Main configuration
/etc/nids/adguard.yaml                       # AdGuard integration config

# Log files
/var/log/nids/nids.log                       # Application logs
/var/log/nids/threats.log                    # Threat detection logs
/var/log/nids/performance.log                # Performance metrics
```

### Monitoring and Maintenance
- **Health Checks**: Automated system health monitoring
- **Performance Metrics**: CPU, memory, and network usage tracking
- **Log Management**: Automatic rotation and cleanup
- **Update Mechanism**: Safe update procedures for models and code
- **Backup Strategy**: Configuration and model backup procedures

### Security Hardening
- **Minimal Privileges**: NIDS runs as non-root user
- **Network Isolation**: Separate network segments where possible
- **Access Control**: Dashboard access restricted to local network
- **Audit Logging**: Comprehensive logging of all system activities
- **Regular Updates**: Automated security updates for system packages
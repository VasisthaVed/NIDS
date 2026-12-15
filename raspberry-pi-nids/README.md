# Raspberry Pi Network Intrusion Detection System

A complete NIDS system adapted for Raspberry Pi deployment with AdGuard Home DNS filtering integration.

## 🍓 Overview

This is the original high-performance NIDS system, adapted and optimized for Raspberry Pi:
- **Full ML Detection**: XGBoost model with 99.91% accuracy
- **ARM Compatible**: All dependencies work on Raspberry Pi
- **AdGuard Integration**: DNS filtering correlation with network analysis
- **Auto-Installation**: One-command setup scripts
- **Web Dashboard**: Real-time monitoring interface
- **24/7 Operation**: Designed for continuous monitoring

## ✨ Features

### Core NIDS Features
- Real-time packet capture and analysis
- Machine learning threat detection (XGBoost)
- Rule-based fallback detection
- 42+ network flow features
- Multi-threaded processing
- Comprehensive logging

### Raspberry Pi Optimizations
- ARM-compatible ML libraries
- Memory usage optimization
- Automatic service management
- Log rotation and cleanup
- Performance monitoring

### AdGuard Home Integration
- DNS query correlation
- Automatic threat domain blocking
- Enhanced threat scoring
- Unified security dashboard

## 🚀 Quick Start

### 1. Copy to Raspberry Pi
```bash
# On your computer, copy the folder to Pi
scp -r raspberry-pi-nids/ pi@your-pi-ip:~/

# SSH to your Pi
ssh pi@your-pi-ip
cd raspberry-pi-nids
```

### 2. Install NIDS
```bash
# Make scripts executable
chmod +x install.sh setup-adguard.sh

# Run installation (will ask for sudo password)
./install.sh
```

### 3. Setup AdGuard Integration (Optional)
```bash
# Install and configure AdGuard Home
./setup-adguard.sh
```

### 4. Start Services
```bash
# Start NIDS monitoring
sudo systemctl start pi-nids

# Start web dashboard
sudo systemctl start pi-nids-dashboard

# Enable auto-start on boot
sudo systemctl enable pi-nids pi-nids-dashboard
```

### 5. Access Dashboard
Open your browser and go to: `http://your-pi-ip:8501`

## 📁 Project Structure

```
raspberry-pi-nids/
├── src/                    # Core NIDS source code
│   ├── main.py            # Main NIDS application
│   ├── packet_capture.py  # Network packet capture
│   ├── threat_detector.py # ML + rule-based detection
│   ├── network_monitor.py # Network monitoring
│   ├── dashboard.py       # Web dashboard
│   └── utils.py           # Utility functions
├── models/                # Pre-trained ML models
│   ├── nids_model.pkl     # XGBoost model
│   ├── scaler.joblib      # Feature scaler
│   └── feature_columns.json
├── config/                # Configuration files
│   └── config.yaml        # Main configuration
├── tests/                 # Test scripts
├── install.sh             # Main installation script
├── setup-adguard.sh       # AdGuard integration setup
├── requirements-pi.txt    # ARM-optimized dependencies
└── README.md              # This file
```

## 🔧 Configuration

### Main Configuration (`/etc/nids/config.yaml`)
```yaml
# Network interface to monitor
network:
  interface: 'eth0'  # or 'wlan0' for WiFi

# ML Model settings
ml_model:
  detection_threshold: 0.85

# AdGuard integration
adguard:
  enabled: true
  url: "http://localhost:3000"
  username: "admin"
  password: "your-password"
```

### Network Interface Detection
The system auto-detects your network interface, but you can specify:
- `eth0` - Ethernet connection
- `wlan0` - WiFi connection

## 📊 Monitoring & Management

### Service Management
```bash
# Check status
sudo systemctl status pi-nids
sudo systemctl status pi-nids-dashboard

# View logs
sudo journalctl -u pi-nids -f
sudo journalctl -u pi-nids-dashboard -f

# Restart services
sudo systemctl restart pi-nids
sudo systemctl restart pi-nids-dashboard
```

### Performance Monitoring
```bash
# Check system resources
htop

# Check network interfaces
ip addr show

# Check NIDS performance
tail -f /var/log/nids/nids.log
```

## 🛡️ AdGuard Home Integration

### What it does:
1. **DNS Correlation**: Links blocked DNS queries to network traffic
2. **Enhanced Detection**: Boosts threat scores for blocked domains
3. **Unified Dashboard**: Shows both network and DNS security events
4. **Auto-blocking**: Optionally blocks malicious domains automatically

### Setup Process:
1. Run `./setup-adguard.sh`
2. Configure AdGuard at `http://your-pi-ip:3000`
3. Set Pi as DNS server on your devices
4. Update credentials in `/etc/nids/config.yaml`

## 🔍 Troubleshooting

### Common Issues:

**Permission Errors:**
```bash
# Fix file permissions
sudo chown -R nids:nids /opt/nids
sudo chown -R nids:nids /var/log/nids
```

**Network Interface Not Found:**
```bash
# List available interfaces
ip addr show

# Update config with correct interface
sudo nano /etc/nids/config.yaml
```

**Dashboard Not Accessible:**
```bash
# Check if service is running
sudo systemctl status pi-nids-dashboard

# Check firewall
sudo ufw status
sudo ufw allow 8501
```

**AdGuard Integration Issues:**
```bash
# Check AdGuard status
sudo systemctl status AdGuardHome

# Test connection
curl http://localhost:3000/control/status
```

## 📋 System Requirements

### Minimum Requirements:
- Raspberry Pi 3B+ or newer
- 2GB RAM (4GB recommended)
- 16GB microSD card (32GB recommended)
- Network connection (Ethernet or WiFi)

### Recommended Setup:
- Raspberry Pi 4B with 4GB+ RAM
- 32GB+ high-speed microSD card
- Ethernet connection for stability
- Heatsink/fan for continuous operation

## 🔒 Security Considerations

- NIDS runs as dedicated `nids` user (not root)
- Web dashboard accessible on local network only
- All data stays on your local network
- Regular security updates via system packages
- Log rotation prevents disk space issues

## 📈 Performance

### Expected Performance:
- **Packet Processing**: 1000+ packets/second
- **Memory Usage**: 200-500MB
- **CPU Usage**: 10-30% on Pi 4
- **Storage**: ~100MB logs per day

### Optimization Tips:
- Use Ethernet instead of WiFi when possible
- Enable log rotation (done automatically)
- Monitor temperature and add cooling if needed
- Use high-speed microSD card (Class 10+)

## 🤝 Contributing

1. Fork the repository
2. Create your feature branch
3. Test on Raspberry Pi hardware
4. Submit a pull request

## 📄 License

MIT License - see LICENSE file for details

## 🆘 Support

- Check logs: `sudo journalctl -u pi-nids -f`
- Test installation: `cd /opt/nids && sudo -u nids ./venv/bin/python tests/test_integration.py`
- Community support: [GitHub Issues](link-to-issues)

---

**Made with ❤️ for Raspberry Pi security enthusiasts**
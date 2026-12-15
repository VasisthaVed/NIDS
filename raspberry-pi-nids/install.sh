#!/bin/bash
# Raspberry Pi NIDS Installation Script

set -e  # Exit on any error

echo "🍓 Raspberry Pi NIDS Installation"
echo "================================="

# Check if running as root
if [[ $EUID -eq 0 ]]; then
   echo "❌ This script should not be run as root"
   echo "Please run as regular user, sudo will be used when needed"
   exit 1
fi

# Check if running on Raspberry Pi
if ! grep -q "Raspberry Pi" /proc/cpuinfo 2>/dev/null; then
    echo "⚠️  Warning: This doesn't appear to be a Raspberry Pi"
    read -p "Continue anyway? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

echo "📋 System Information:"
echo "OS: $(lsb_release -d | cut -f2)"
echo "Architecture: $(uname -m)"
echo "Memory: $(free -h | grep Mem | awk '{print $2}')"
echo

# Update system
echo "🔄 Updating system packages..."
sudo apt update && sudo apt upgrade -y

# Install system dependencies
echo "📦 Installing system dependencies..."
sudo apt install -y \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    build-essential \
    libpcap-dev \
    tcpdump \
    git \
    curl \
    wget \
    sqlite3 \
    nginx \
    systemd

# Create NIDS user if it doesn't exist
if ! id "nids" &>/dev/null; then
    echo "👤 Creating NIDS user..."
    sudo useradd -r -s /bin/false -d /opt/nids nids
fi

# Create directories
echo "📁 Creating directories..."
sudo mkdir -p /opt/nids
sudo mkdir -p /var/log/nids
sudo mkdir -p /etc/nids

# Copy files
echo "📋 Installing NIDS files..."
sudo cp -r . /opt/nids/
sudo chown -R nids:nids /opt/nids
sudo chown -R nids:nids /var/log/nids

# Create Python virtual environment
echo "🐍 Setting up Python environment..."
cd /opt/nids
sudo -u nids python3 -m venv venv
sudo -u nids /opt/nids/venv/bin/pip install --upgrade pip

# Install Python dependencies
echo "📦 Installing Python packages..."
sudo -u nids /opt/nids/venv/bin/pip install -r requirements-pi.txt

# Set up configuration
echo "⚙️  Setting up configuration..."
sudo cp config/config.yaml /etc/nids/
sudo chown nids:nids /etc/nids/config.yaml

# Create systemd service
echo "🔧 Creating systemd service..."
sudo tee /etc/systemd/system/pi-nids.service > /dev/null <<EOF
[Unit]
Description=Raspberry Pi Network Intrusion Detection System
After=network.target
Wants=network.target

[Service]
Type=simple
User=nids
Group=nids
WorkingDirectory=/opt/nids
Environment=PATH=/opt/nids/venv/bin
ExecStart=/opt/nids/venv/bin/python src/main.py --interface eth0 --config /etc/nids/config.yaml
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

# Create dashboard service
sudo tee /etc/systemd/system/pi-nids-dashboard.service > /dev/null <<EOF
[Unit]
Description=Raspberry Pi NIDS Dashboard
After=network.target pi-nids.service
Wants=network.target

[Service]
Type=simple
User=nids
Group=nids
WorkingDirectory=/opt/nids
Environment=PATH=/opt/nids/venv/bin
ExecStart=/opt/nids/venv/bin/streamlit run src/dashboard.py --server.port 8501 --server.address 0.0.0.0
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

# Reload systemd
sudo systemctl daemon-reload

# Set up log rotation
echo "📝 Setting up log rotation..."
sudo tee /etc/logrotate.d/pi-nids > /dev/null <<EOF
/var/log/nids/*.log {
    daily
    rotate 7
    compress
    delaycompress
    missingok
    notifempty
    create 644 nids nids
    postrotate
        systemctl reload pi-nids
    endscript
}
EOF

# Configure firewall (if ufw is installed)
if command -v ufw &> /dev/null; then
    echo "🔥 Configuring firewall..."
    sudo ufw allow 8501/tcp comment "NIDS Dashboard"
fi

# Test installation
echo "🧪 Testing installation..."
cd /opt/nids
sudo -u nids /opt/nids/venv/bin/python -c "
import sys
sys.path.append('src')
from packet_capture import PacketCapture
from threat_detector import ThreatDetector
print('✅ NIDS modules imported successfully')
"

echo
echo "🎉 Installation completed successfully!"
echo
echo "📋 Next steps:"
echo "1. Configure your settings in /etc/nids/config.yaml"
echo "2. Start the NIDS service: sudo systemctl start pi-nids"
echo "3. Start the dashboard: sudo systemctl start pi-nids-dashboard"
echo "4. Enable auto-start: sudo systemctl enable pi-nids pi-nids-dashboard"
echo "5. Access dashboard at: http://$(hostname -I | awk '{print $1}'):8501"
echo
echo "📊 Useful commands:"
echo "- Check status: sudo systemctl status pi-nids"
echo "- View logs: sudo journalctl -u pi-nids -f"
echo "- Stop service: sudo systemctl stop pi-nids"
echo
echo "🔧 For AdGuard integration, run: ./setup-adguard.sh"
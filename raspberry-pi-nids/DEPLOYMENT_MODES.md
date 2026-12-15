# Raspberry Pi NIDS Deployment Modes

## 🔍 Deployment Options Analysis

### Mode 1: Passive Monitor (RECOMMENDED)
```
Internet ──► Router ──► Switch ──► Devices
                │
                └──► Pi NIDS (Monitor Port)
```

**Pros:**
- ✅ **Zero latency impact** on network traffic
- ✅ **No packet loss** for normal traffic
- ✅ **Easy setup** - just connect Pi to switch
- ✅ **Safe** - Pi failure doesn't affect network

**Cons:**
- ⚠️ May miss some traffic (depends on switch)
- ⚠️ Requires managed switch with port mirroring (optional)

**Performance:**
- Network Speed: **No impact**
- Latency: **No impact** 
- Pi Load: **Low to Medium**

### Mode 2: Inline Bridge (NOT RECOMMENDED)
```
Internet ──► Router ──► Pi NIDS ──► Switch ──► Devices
```

**Pros:**
- ✅ Sees **all traffic** guaranteed
- ✅ Can **block traffic** in real-time

**Cons:**
- ❌ **Adds latency**: 1-5ms
- ❌ **Throughput bottleneck**: ~100-300 Mbps max
- ❌ **Single point of failure**
- ❌ **Complex setup**

**Performance:**
- Network Speed: **Limited to Pi capacity**
- Latency: **+1-5ms**
- Pi Load: **High**

### Mode 3: DNS Gateway + Monitor (BEST BALANCE)
```
Internet ──► Router ──► Pi (DNS + Monitor) ──► Devices
                │              │
                └──────────────┘
```

**Setup:**
- Pi runs **AdGuard DNS** (port 53)
- Pi **monitors** network traffic passively
- Devices use Pi as **DNS server**
- Traffic flows normally through router

**Pros:**
- ✅ **DNS filtering** for all devices
- ✅ **Network monitoring** without routing
- ✅ **Minimal latency impact** (DNS only)
- ✅ **Easy to implement**

**Cons:**
- ⚠️ DNS queries add ~1-2ms
- ⚠️ Pi failure affects DNS resolution

**Performance:**
- Network Speed: **No impact**
- DNS Latency: **+1-2ms**
- Pi Load: **Medium**

## 📊 Performance Benchmarks

### Raspberry Pi 4B (4GB) Capacity:
- **Packet Processing**: 1,000-2,000 packets/second
- **DNS Queries**: 10,000+ queries/second
- **Network Throughput**: 300-400 Mbps (if routing)
- **Memory Usage**: 200-500MB for NIDS
- **CPU Usage**: 10-30% under normal load

### Raspberry Pi 3B+ (1GB) Capacity:
- **Packet Processing**: 500-1,000 packets/second
- **DNS Queries**: 5,000+ queries/second
- **Network Throughput**: 100-200 Mbps (if routing)
- **Memory Usage**: 150-300MB for NIDS
- **CPU Usage**: 20-50% under normal load

## 🚀 Recommended Configuration

### For Home Networks (<100 Mbps):
```yaml
# Optimal settings for home use
network:
  mode: "dns_gateway_monitor"  # Mode 3
  interface: "eth0"
  packet_sampling: 1  # Monitor every packet
  
performance:
  max_packets_per_second: 1000
  ml_processing: true
  buffer_size: "64MB"
  
adguard:
  enabled: true
  cache_size: "64MB"
  upstream_dns: ["1.1.1.1", "8.8.8.8"]
```

### For Small Office (<500 Mbps):
```yaml
# Optimized for higher traffic
network:
  mode: "passive_monitor"  # Mode 1
  interface: "eth0"
  packet_sampling: 2  # Monitor every 2nd packet
  
performance:
  max_packets_per_second: 2000
  ml_processing: true
  buffer_size: "128MB"
  
adguard:
  enabled: true
  cache_size: "128MB"
  upstream_dns: ["1.1.1.1", "8.8.8.8"]
```

### For High-Traffic Networks (>500 Mbps):
```yaml
# Maximum performance mode
network:
  mode: "passive_monitor"  # Mode 1 only
  interface: "eth0"
  packet_sampling: 5  # Monitor every 5th packet
  
performance:
  max_packets_per_second: 500
  ml_processing: false  # Rule-based only
  buffer_size: "32MB"
  
adguard:
  enabled: false  # Separate DNS server recommended
```

## 🔧 Network Setup Instructions

### Setup Mode 3 (DNS Gateway + Monitor) - RECOMMENDED

#### Step 1: Configure Pi Network
```bash
# Set static IP for Pi
sudo nano /etc/dhcpcd.conf

# Add these lines:
interface eth0
static ip_address=192.168.1.100/24
static routers=192.168.1.1
static domain_name_servers=1.1.1.1 8.8.8.8
```

#### Step 2: Configure Router
1. Set Pi IP as **DNS server** in router settings
2. Or configure each device to use Pi DNS: `192.168.1.100`

#### Step 3: Verify Setup
```bash
# Test DNS resolution
nslookup google.com 192.168.1.100

# Test network monitoring
sudo tcpdump -i eth0 -c 10

# Check AdGuard
curl http://192.168.1.100:3000/control/status
```

## 📈 Performance Monitoring

### Real-time Monitoring Commands:
```bash
# Monitor Pi performance
htop

# Check network interface stats
cat /proc/net/dev

# Monitor packet capture
sudo netstat -i

# Check NIDS performance
tail -f /var/log/nids/performance.log
```

### Performance Alerts:
- **CPU > 80%**: Reduce packet sampling
- **Memory > 90%**: Enable log rotation
- **Packet loss > 1%**: Increase buffer size
- **DNS latency > 10ms**: Check upstream servers

## 🛡️ Failsafe Mechanisms

### Automatic Performance Adjustment:
```python
def adjust_performance():
    cpu_usage = get_cpu_usage()
    memory_usage = get_memory_usage()
    
    if cpu_usage > 80:
        # Reduce ML processing
        disable_ml_temporarily()
        increase_packet_sampling()
    
    if memory_usage > 90:
        # Clear buffers
        flush_packet_buffers()
        rotate_logs_early()
    
    if packet_loss_detected():
        # Reduce processing load
        switch_to_rule_based_only()
```

### Emergency Bypass:
- **Hardware button**: Reset to safe mode
- **SSH command**: `sudo systemctl stop pi-nids`
- **Network failover**: Router continues without Pi DNS

## 💡 Optimization Tips

### For Maximum Performance:
1. **Use Ethernet** instead of WiFi
2. **High-speed SD card** (Class 10, A2 rating)
3. **Adequate cooling** (heatsink + fan)
4. **Dedicated power supply** (3A+ for Pi 4)
5. **Minimal OS** (Raspberry Pi OS Lite)

### For Reliability:
1. **UPS backup** for power stability
2. **Watchdog timer** for automatic restart
3. **Log rotation** to prevent disk full
4. **Health monitoring** with alerts
5. **Regular backups** of configuration

## 🎯 Conclusion

**Recommended approach**: Use **Mode 3 (DNS Gateway + Monitor)**
- Provides both DNS filtering and network monitoring
- Minimal impact on network performance
- Easy to set up and maintain
- Suitable for most home/small office networks

**Performance impact**: 
- Network speed: **No impact**
- DNS latency: **+1-2ms** (negligible)
- Pi resource usage: **Moderate**

This gives you the best balance of security features with minimal performance impact!
"""
Network Intrusion Detection System Dashboard

Author: Vasistha Ved
Created: February 2025
"""

import os
import time
import logging
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from typing import Dict, List, Any
from datetime import timedelta
import psutil
from network_monitor import NetworkMonitor
from utils import format_bytes, setup_logging
import numpy as np
from collections import defaultdict

# Set up logging
logger = setup_logging(__name__)

def display_system_info():
    st.markdown("""
    ### Network Intrusion Detection System (NIDS)
    
    A real-time network monitoring and threat detection system that uses machine learning
    to identify potential network intrusions and DDoS attacks.
    
    **Key Features:**
    - Real-time packet capture and analysis
    - ML-based threat detection
    - DDoS attack detection
    - Network traffic visualization
    - Protocol analysis
    
    **Components:**
    - `dashboard.py`: Real-time monitoring interface
    - `network_monitor.py`: Core monitoring system
    - `packet_capture.py`: Network packet capture
    - `threat_detector.py`: ML-based threat detection
    - `feature_extraction.py`: Network feature extraction
    
    **Author:** Vasistha Ved
    **Version:** 1.0.0
    """)

def display_threat_alerts(monitor):
    """Display threat alerts section"""
    st.header("🚨 Threat Alerts")
    
    # Recent threats
    if monitor.stats.get('recent_threats'):
        for threat in monitor.stats['recent_threats'][-5:]:  # Show last 5 threats
            with st.expander(f"Threat Detected at {threat['timestamp']}", expanded=True):
                st.write(f"Source IP: {threat.get('src_ip', 'Unknown')}")
                st.write(f"Type: {threat.get('type', 'Unknown')}")
                st.write(f"Confidence: {threat.get('confidence', 0):.2f}%")
                st.write(f"Details: {threat.get('details', 'No additional details')}")
    else:
        st.info("No threats detected")

def display_traffic_stats(monitor):
    """Display traffic statistics"""
    st.subheader("📊 Traffic Statistics")
    
    col1, col2 = st.columns(2)
    
    with col1:
        st.metric(
            "Packets Processed",
            f"{monitor.stats.get('packets_processed', 0):,}"
        )
    
    with col2:
        st.metric(
            "Bytes Processed",
            format_bytes(monitor.stats.get('bytes_processed', 0))
        )

def display_protocol_distribution(monitor):
    """Display protocol distribution"""
    st.subheader("📡 Protocol Distribution")
    protocols = dict(monitor.stats.get('protocols', {}))
    if protocols:
        # Create pie chart for protocol distribution
        protocol_df = pd.DataFrame([
            {'Protocol': proto, 'Count': count}
            for proto, count in protocols.items()
            if count > 0
        ])
        if not protocol_df.empty:
            fig = px.pie(
                protocol_df,
                values='Count',
                names='Protocol',
                title='Protocol Distribution'
            )
            st.plotly_chart(fig, use_container_width=True)

def display_traffic_analysis():
    """Display network traffic analysis"""
    st.header("📊 Traffic Analysis")
    
    # Get traffic data
    if 'traffic_data' not in st.session_state:
        st.session_state.traffic_data = {
            'timestamps': [],
            'packets': [],
            'bytes': [],
            'protocols': defaultdict(list)
        }
    
    # Update traffic data
    current_time = time.time()
    st.session_state.traffic_data['timestamps'].append(current_time)
    
    # Get current stats
    packets = st.session_state.monitor.stats.get('packets_processed', 0)
    bytes_processed = st.session_state.monitor.stats.get('bytes_processed', 0)
    protocols = st.session_state.monitor.stats.get('protocols', {})
    
    st.session_state.traffic_data['packets'].append(packets)
    st.session_state.traffic_data['bytes'].append(bytes_processed)
    
    # Keep only last 100 points
    max_points = 100
    if len(st.session_state.traffic_data['timestamps']) > max_points:
        st.session_state.traffic_data['timestamps'] = st.session_state.traffic_data['timestamps'][-max_points:]
        st.session_state.traffic_data['packets'] = st.session_state.traffic_data['packets'][-max_points:]
        st.session_state.traffic_data['bytes'] = st.session_state.traffic_data['bytes'][-max_points:]
    
    # Create figure
    fig = go.Figure()
    
    # Add packet rate
    fig.add_trace(go.Scatter(
        x=st.session_state.traffic_data['timestamps'],
        y=np.diff(st.session_state.traffic_data['packets'], prepend=0),
        name='Packets/s',
        line=dict(color='blue')
    ))
    
    # Add protocol distribution if available
    for protocol, count in protocols.items():
        if count > 0:
            fig.add_trace(go.Scatter(
                x=st.session_state.traffic_data['timestamps'][-1:],
                y=[count],
                name=f'{protocol} packets',
                mode='markers',
                marker=dict(
                    size=10,
                    symbol='circle'
                )
            ))
    
    # Update layout
    fig.update_layout(
        title='Network Traffic Analysis',
        xaxis_title='Time',
        yaxis_title='Packets per Second',
        showlegend=True,
        height=400,
        margin=dict(l=0, r=0, t=40, b=0),
        template='plotly_dark',
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1
        )
    )
    
    # Display the figure
    st.plotly_chart(fig, use_container_width=True)

def display_active_connections():
    """Display active network connections"""
    st.subheader("🔌 Active Connections")
    
    if 'monitor' in st.session_state and 'active_connections' in st.session_state.monitor.stats:
        connections = list(st.session_state.monitor.stats['active_connections'])
        if connections:
            # Create a DataFrame for better display
            conn_data = []
            for conn in connections:
                proto, details = conn.split(':', 1)
                conn_data.append({
                    'Protocol': proto,
                    'Connection Details': details
                })
            
            df = pd.DataFrame(conn_data)
            st.dataframe(df, use_container_width=True)
        else:
            st.info("No active connections")
    else:
        st.info("No active connections")

def display_alerts(network_monitor):
    """Display security alerts with enhanced formatting"""
    st.header("🚨 Threat Alerts", divider='red')
    
    alerts = network_monitor.stats.get('security_alerts', [])
    if not alerts:
        st.info("No threats detected")
        return
        
    # Sort alerts by timestamp (newest first)
    alerts = sorted(alerts, key=lambda x: x['timestamp'], reverse=True)
    
    for alert in alerts:
        # Create color-coded alert box
        severity_color = {
            'Port Scan': 'yellow',
            'SYN Flood': 'orange',
            'DoS Attack': 'red',
            'Blacklisted IP': 'purple'
        }.get(alert['threat_type'], 'blue')
        
        with st.container():
            st.markdown(
                f"""
                <div style='padding: 10px; border-left: 5px solid {severity_color}; background-color: rgba(255,255,255,0.1); margin-bottom: 10px;'>
                    <h4 style='color: {severity_color}; margin: 0;'>{alert['threat_type']}</h4>
                    <p style='margin: 5px 0;'><b>Source IP:</b> {alert['src_ip']}</p>
                    <p style='margin: 5px 0;'><b>Details:</b> {alert['details']}</p>
                    <p style='margin: 5px 0; font-size: 0.8em;'><b>Time:</b> {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(alert['timestamp']))}</p>
                </div>
                """,
                unsafe_allow_html=True
            )

def get_most_active_interface() -> str:
    """Get the most active network interface based on traffic"""
    try:
        max_bytes = 0
        most_active = None
        
        # Get network I/O counters for all interfaces
        net_io = psutil.net_io_counters(pernic=True)
        
        for iface, stats in net_io.items():
            # Skip loopback and virtual interfaces
            if (
                not iface.startswith(('lo', 'veth', 'docker', 'br-', 'tun', 'tap'))
                and 'Loopback' not in iface
            ):
                total_bytes = stats.bytes_sent + stats.bytes_recv
                if total_bytes > max_bytes:
                    max_bytes = total_bytes
                    most_active = iface
        
        return most_active
    except Exception as e:
        logger.error(f"Error getting most active interface: {str(e)}")
        return None

def main():
    try:
        # Set page config
        st.set_page_config(
            page_title="Network Intrusion Detection System",
            page_icon="🛡️",
            layout="wide"
        )
        
        # Use session state to maintain scroll position
        if 'scroll_position' not in st.session_state:
            st.session_state.scroll_position = 0
        
        # Title
        st.title("🛡️ Network Intrusion Detection System")
        st.markdown("*Developed by Vasistha Ved*")
        
        # Initialize network monitor if not exists
        if 'monitor' not in st.session_state:
            st.session_state.monitor = NetworkMonitor()
        
        # System Information
        with st.expander("🖥️ System Information", expanded=True):
            display_system_info()
        
        # Interface Selection
        available_interfaces = st.session_state.monitor.get_available_interfaces()
        if not available_interfaces:
            st.error("❌ No network interfaces found!")
            st.info("💡 Make sure you have active network connections and proper permissions")
            return
            
        # Get interface details and sort by activity
        net_if_addrs = psutil.net_if_addrs()
        net_io = psutil.net_io_counters(pernic=True)
        interface_options = []
        interface_activity = {}
        
        for iface in available_interfaces:
            # Get IP address
            ip_address = "Unknown"
            for addr in net_if_addrs.get(iface, []):
                if addr.family == 2:  # AF_INET (IPv4)
                    ip_address = addr.address
                    break
            
            # Get activity level
            if iface in net_io:
                total_bytes = net_io[iface].bytes_sent + net_io[iface].bytes_recv
                interface_activity[iface] = total_bytes
            else:
                interface_activity[iface] = 0
            
            interface_options.append(f"{iface} ({ip_address})")
        
        # Sort interfaces by activity
        interface_options.sort(
            key=lambda x: interface_activity[x.split(" (")[0]], 
            reverse=True
        )
        
        # Get most active interface
        most_active = get_most_active_interface()
        default_index = 0
        if most_active:
            for i, opt in enumerate(interface_options):
                if most_active in opt:
                    default_index = i
                    break
        
        # Interface selection with detailed info
        selected_interface_full = st.selectbox(
            "🔌 Select Network Interface",
            interface_options,
            index=default_index,
            help="Choose the network interface to monitor. Sorted by activity level (most active first)"
        )
        
        # Extract interface name
        selected_interface = selected_interface_full.split(" (")[0] if selected_interface_full else None
        
        if selected_interface:
            # Display interface details
            try:
                net_io = psutil.net_io_counters(pernic=True)[selected_interface]
                st.code(f"""
Interface Details:
- Name: {selected_interface}
- IP: {selected_interface_full.split('(')[1].strip(')')}
- Bytes Sent: {format_bytes(net_io.bytes_sent)}
- Bytes Received: {format_bytes(net_io.bytes_recv)}
- Packets Sent: {net_io.packets_sent:,}
- Packets Received: {net_io.packets_recv:,}
- Activity Level: {format_bytes(interface_activity[selected_interface])}/s
""")
            except Exception as e:
                st.warning(f"Could not fetch interface details: {str(e)}")
        
        # Monitoring Controls
        col1, col2 = st.columns([1, 5])
        with col1:
            if not st.session_state.monitor.is_running():
                if st.button("🎯 Start Monitoring", type="primary"):
                    try:
                        # Create new monitor with selected interface
                        st.session_state.monitor = NetworkMonitor(interface=selected_interface)
                        st.session_state.monitor.start_monitoring()
                        st.success("✅ Monitoring started!")
                    except Exception as e:
                        st.error(f"Failed to start monitoring: {str(e)}")
                        st.info("💡 Try running with administrator privileges")
            else:
                if st.button("⏹️ Stop Monitoring", type="secondary"):
                    st.session_state.monitor.stop_monitoring()
                    st.warning("Monitoring stopped")
        
        with col2:
            if st.session_state.monitor.is_running():
                st.success("✅ Monitoring Active")
                if st.session_state.monitor.stats.get('start_time'):
                    uptime = time.time() - st.session_state.monitor.stats['start_time']
                    st.write(f"⏱️ Uptime: {timedelta(seconds=int(uptime))}")
            else:
                st.warning("⚠️ Monitoring Inactive")
        
        # Main dashboard
        if st.session_state.monitor.is_running():
            # Traffic Statistics
            col1, col2 = st.columns(2)
            with col1:
                display_traffic_stats(st.session_state.monitor)
            with col2:
                display_protocol_distribution(st.session_state.monitor)
            
            # Traffic Analysis
            display_traffic_analysis()
            
            # Active Connections
            display_active_connections()
            
            # Security Alerts
            display_alerts(st.session_state.monitor)
        
        # Use a placeholder for auto-refresh instead of st.rerun()
        if st.session_state.monitor.is_running():
            placeholder = st.empty()
            with placeholder.container():
                time.sleep(1)
            placeholder.empty()
            
    except Exception as e:
        logger.error(f"Error in dashboard: {str(e)}")
        st.error(f"Dashboard error: {str(e)}")

if __name__ == "__main__":
    main()
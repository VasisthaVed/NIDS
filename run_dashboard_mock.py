#!/usr/bin/env python3
"""
Run dashboard in mock mode for testing
"""

import sys
import os
import subprocess

# Add src directory to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))

def modify_dashboard_for_mock():
    """Modify dashboard to use mock mode"""
    dashboard_path = "src/dashboard.py"
    
    # Read the dashboard file
    with open(dashboard_path, 'r') as f:
        content = f.read()
    
    # Check if already modified
    if 'mock_mode=True' in content:
        print("Dashboard already configured for mock mode")
        return
    
    # Replace NetworkMonitor initialization
    original = "st.session_state.monitor = NetworkMonitor()"
    replacement = "st.session_state.monitor = NetworkMonitor(mock_mode=True)"
    
    if original in content:
        content = content.replace(original, replacement)
        
        # Write back
        with open(dashboard_path, 'w') as f:
            f.write(content)
        
        print("✓ Dashboard configured for mock mode")
    else:
        print("⚠ Could not find NetworkMonitor initialization to modify")

def main():
    print("Starting NIDS Dashboard in Mock Mode")
    print("=" * 40)
    
    # Modify dashboard for mock mode
    modify_dashboard_for_mock()
    
    print("\nStarting Streamlit dashboard...")
    print("The dashboard will open in your web browser")
    print("Press Ctrl+C to stop the dashboard")
    print("\nNote: Running in MOCK MODE - simulated network traffic")
    
    try:
        # Run streamlit
        subprocess.run([
            sys.executable, "-m", "streamlit", "run", 
            "src/dashboard.py", 
            "--server.headless", "false"
        ])
    except KeyboardInterrupt:
        print("\nDashboard stopped by user")
    except Exception as e:
        print(f"Error running dashboard: {e}")

if __name__ == "__main__":
    main()
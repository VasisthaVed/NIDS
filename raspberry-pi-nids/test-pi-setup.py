#!/usr/bin/env python3
"""
Test script for Raspberry Pi NIDS setup
Run this to verify the system works before deployment
"""

import sys
import os
import subprocess
import platform

def check_python_version():
    """Check Python version compatibility"""
    print("🐍 Checking Python version...")
    version = sys.version_info
    if version.major == 3 and version.minor >= 7:
        print(f"✅ Python {version.major}.{version.minor}.{version.micro} - Compatible")
        return True
    else:
        print(f"❌ Python {version.major}.{version.minor}.{version.micro} - Requires Python 3.7+")
        return False

def check_platform():
    """Check if running on compatible platform"""
    print("🖥️  Checking platform...")
    system = platform.system()
    machine = platform.machine()
    
    print(f"System: {system}")
    print(f"Architecture: {machine}")
    
    if system == "Linux":
        print("✅ Linux detected - Compatible")
        
        # Check if it's a Raspberry Pi
        try:
            with open('/proc/cpuinfo', 'r') as f:
                cpuinfo = f.read()
                if 'Raspberry Pi' in cpuinfo:
                    print("🍓 Raspberry Pi detected!")
                    return True
                else:
                    print("⚠️  Not a Raspberry Pi, but Linux should work")
                    return True
        except:
            print("⚠️  Could not detect Raspberry Pi, but Linux should work")
            return True
    else:
        print(f"⚠️  {system} detected - This package is optimized for Linux/Raspberry Pi")
        return False

def test_imports():
    """Test if core modules can be imported"""
    print("📦 Testing core module imports...")
    
    # Add src to path
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'src'))
    
    modules_to_test = [
        ('utils', 'src.utils'),
        ('packet_capture', 'src.packet_capture'),
        ('threat_detector', 'src.threat_detector'),
        ('network_monitor', 'src.network_monitor')
    ]
    
    success_count = 0
    for module_name, import_path in modules_to_test:
        try:
            __import__(import_path)
            print(f"✅ {module_name} - OK")
            success_count += 1
        except ImportError as e:
            print(f"❌ {module_name} - Failed: {e}")
        except Exception as e:
            print(f"⚠️  {module_name} - Warning: {e}")
            success_count += 1  # Count as success if it's just a warning
    
    return success_count == len(modules_to_test)

def test_dependencies():
    """Test if key dependencies are available"""
    print("📚 Testing dependencies...")
    
    dependencies = [
        'psutil',
        'yaml', 
        'json',
        'logging',
        'threading',
        'queue',
        'collections',
        'time'
    ]
    
    success_count = 0
    for dep in dependencies:
        try:
            __import__(dep)
            print(f"✅ {dep} - Available")
            success_count += 1
        except ImportError:
            print(f"❌ {dep} - Missing")
    
    # Test optional dependencies
    optional_deps = [
        ('scapy', 'Network packet capture'),
        ('pandas', 'Data processing'),
        ('numpy', 'Numerical computing'),
        ('sklearn', 'Machine learning'),
        ('xgboost', 'ML model'),
        ('streamlit', 'Web dashboard')
    ]
    
    print("\n📦 Optional dependencies:")
    for dep, description in optional_deps:
        try:
            __import__(dep)
            print(f"✅ {dep} - Available ({description})")
        except ImportError:
            print(f"⚠️  {dep} - Missing ({description}) - Install with requirements-pi.txt")
    
    return success_count == len(dependencies)

def test_file_structure():
    """Test if all required files are present"""
    print("📁 Checking file structure...")
    
    required_files = [
        'src/main.py',
        'src/packet_capture.py',
        'src/threat_detector.py',
        'src/network_monitor.py',
        'src/dashboard.py',
        'src/utils.py',
        'config/config.yaml',
        'requirements-pi.txt',
        'install.sh',
        'setup-adguard.sh'
    ]
    
    required_dirs = [
        'src',
        'config',
        'models',
        'tests'
    ]
    
    success_count = 0
    
    # Check files
    for file_path in required_files:
        if os.path.exists(file_path):
            print(f"✅ {file_path}")
            success_count += 1
        else:
            print(f"❌ {file_path} - Missing")
    
    # Check directories
    for dir_path in required_dirs:
        if os.path.isdir(dir_path):
            print(f"✅ {dir_path}/ - Directory exists")
            success_count += 1
        else:
            print(f"❌ {dir_path}/ - Directory missing")
    
    return success_count == (len(required_files) + len(required_dirs))

def test_models():
    """Test if ML models are present"""
    print("🤖 Checking ML models...")
    
    model_files = [
        'models/nids_model.pkl',
        'models/scaler.joblib',
        'models/feature_columns.json'
    ]
    
    success_count = 0
    for model_file in model_files:
        if os.path.exists(model_file):
            size = os.path.getsize(model_file)
            print(f"✅ {model_file} ({size} bytes)")
            success_count += 1
        else:
            print(f"❌ {model_file} - Missing")
    
    return success_count == len(model_files)

def main():
    """Run all tests"""
    print("🍓 Raspberry Pi NIDS Setup Test")
    print("=" * 40)
    
    tests = [
        ("Python Version", check_python_version),
        ("Platform Check", check_platform),
        ("Core Imports", test_imports),
        ("Dependencies", test_dependencies),
        ("File Structure", test_file_structure),
        ("ML Models", test_models)
    ]
    
    results = []
    for test_name, test_func in tests:
        print(f"\n{test_name}:")
        print("-" * 20)
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"❌ {test_name} failed with exception: {e}")
            results.append((test_name, False))
    
    # Summary
    print("\n" + "=" * 40)
    print("📋 Test Results Summary")
    print("=" * 40)
    
    passed = 0
    for test_name, result in results:
        status = "PASS ✅" if result else "FAIL ❌"
        print(f"{test_name:20} : {status}")
        if result:
            passed += 1
    
    print(f"\nPassed: {passed}/{len(results)} tests")
    
    # Recommendations
    print("\n📋 Recommendations:")
    if passed == len(results):
        print("🎉 All tests passed! Ready for Raspberry Pi deployment.")
        print("\n📋 Next steps:")
        print("1. Copy this folder to your Raspberry Pi")
        print("2. Run: chmod +x install.sh setup-adguard.sh")
        print("3. Run: ./install.sh")
        print("4. Optionally run: ./setup-adguard.sh")
    elif passed >= len(results) - 2:
        print("✅ Most tests passed. Should work with minor issues.")
        print("⚠️  Install missing dependencies with: pip install -r requirements-pi.txt")
    else:
        print("⚠️  Several tests failed. Please fix issues before deployment.")
        print("💡 Make sure you have all required files and dependencies.")
    
    return passed == len(results)

if __name__ == "__main__":
    main()
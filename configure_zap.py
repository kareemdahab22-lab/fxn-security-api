#!/usr/bin/env python3
"""
Configure ZAP connection settings
This script helps you set up the correct ZAP host and port
"""

print("=" * 80)
print("ZAP CONNECTION CONFIGURATION")
print("=" * 80)

print("\nCurrent ZAP configuration in zap_wrapper.py:")
print("  Host: zaproxy (Docker container name)")
print("  Port: 8080")
print("\nThis configuration assumes ZAP is in the same Docker network.")
print("\n" + "=" * 80)
print("REMOTE ZAP CONFIGURATION")
print("=" * 80)

print("\nTo connect to a remote ZAP instance, you need to:")
print("\n1. Know the ZAP host IP address or hostname")
print("2. Know the ZAP port (default: 8080)")
print("3. Know the ZAP API key (if enabled)")

print("\n" + "=" * 80)
print("CONFIGURATION OPTIONS")
print("=" * 80)

print("\nOption 1: Environment Variables (Recommended)")
print("-" * 80)
print("Set these environment variables:")
print("  ZAP_HOST=<remote-host-ip-or-hostname>")
print("  ZAP_PORT=8080")
print("  ZAP_API_KEY=<your-api-key>  # Optional if API key is disabled")
print("\nExample:")
print("  $env:ZAP_HOST='192.168.1.100'")
print("  $env:ZAP_PORT='8080'")

print("\nOption 2: Update zap_wrapper.py directly")
print("-" * 80)
print("Edit zap_wrapper.py line 90-91:")
print("  self.zap_host = 'zaproxy'  # Change to your ZAP host IP")
print("  self.zap_port = 8080       # Change if using different port")

print("\n" + "=" * 80)
print("WHAT'S YOUR ZAP HOST?")
print("=" * 80)
print("\nPlease provide:")
print("  1. ZAP Host IP or hostname: _________________")
print("  2. ZAP Port (default 8080): _________________")
print("  3. ZAP API Key (if enabled): _________________")

print("\nOnce you provide this information, I can update the configuration.")

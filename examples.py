# type: ignore
import os
import meraki
import time
import csv
import json
from collections import defaultdict

# --- 0. Introduction and Setup Guide ---
#
# Welcome to this Meraki API Python example script!
#
# This script demonstrates various interactions with the Cisco Meraki Dashboard API
# using the official Meraki Python SDK. It's designed to be a learning resource
# for beginners in Python and the Meraki API.
#
# What this script does:
# - Provides functions to list networks, devices, and clients.
# - Shows how to configure wireless (SSID) settings.
# - Demonstrates managing switch port VLANs.
# - Explores security appliance (MX) features like content filtering, IDS/IPS,
#   firewall rules, and VLAN management (including cloning VLANs between networks).
# - Includes examples for live tools like MAC address table lookup.
#
# Prerequisites:
# 1. Python 3.7+ installed.
# 2. Meraki Dashboard API Key: You can generate this from your Meraki Dashboard
#    (Organization > Settings > API Access). Keep it secure!
# 3. Meraki Python SDK installed: `pip install meraki`
# 4. An active Meraki organization and network(s) to interact with.
#
# How to set up your API Key:
# It's highly recommended to store your API key as an environment variable
# for security reasons. This script expects it to be named 'MK_CSM_KEY'.
#
# On Linux/macOS:
#    export MK_CSM_KEY="YOUR_MERAKI_API_KEY"
# On Windows (Command Prompt):
#    set MK_CSM_KEY="YOUR_MERAKI_API_KEY"
# On Windows (PowerShell):
#    $env:MK_CSM_KEY="YOUR_MERAKI_API_KEY"
#
# Alternatively, you can create a `.env` file in the same directory as this script
# with the content: `MK_CSM_KEY="YOUR_MERAKI_API_KEY"` and use a library like `python-dotenv`
# to load it (though this script directly uses `os.getenv`).
#
# Important Note:
# This script contains examples that can modify your Meraki network configuration.
# ALWAYS test in a lab or non-production environment first.
#
# The `type: ignore` at the top is a comment for static type checkers (like mypy)
# to ignore potential type issues, which is common in example scripts.

# --- Global Configuration ---
# Replace these placeholder values with your actual Meraki Organization ID, Network ID, and Device Serials.
# You can find these IDs in the Meraki Dashboard URL or by using the `list_all_networks` and `list_all_devices` functions.

API_KEY = os.getenv('MK_CSM_KEY') # Meraki API Key, loaded from environment variable
if not API_KEY:
    print("CRITICAL ERROR: Meraki API Key (MK_CSM_KEY) not found in environment variables.")
    print("Please set the 'MK_CSM_KEY' environment variable before running the script.")
    exit() # Exit if API key is not set, as the script cannot function without it.

ORG_ID = "YOUR_ORGANIZATION_ID" # Example: "123456" - Find this in your Meraki Dashboard URL: dashboard.meraki.com/o/YOUR_ORGANIZATION_ID/...
NETWORK_ID = 'YOUR_NETWORK_ID' # Example: "L_1234567890123456789" - Find this in your Meraki Dashboard URL: dashboard.meraki.com/o/.../n/YOUR_NETWORK_ID/...
SERIAL_MX = "YOUR_MX_SERIAL_NUMBER" # Example: "Q2XX-YYYY-ZZZZ" - Serial of your Meraki MX security appliance
SERIAL_MS = "YOUR_MS_SERIAL_NUMBER" # Example: "Q2AA-BBBB-CCCC" - Serial of your Meraki MS switch

# Initialize Meraki Dashboard API with rate limiting and retry settings
# The Meraki SDK automatically handles API rate limiting and retries, which is
# crucial for robust scripts that interact with the API frequently.
# 'suppress_logging=True' is used to prevent the Meraki SDK from printing extensive logs
# to the console, keeping the output cleaner for this example.
dashboard = meraki.DashboardAPI(
    api_key=API_KEY,
    suppress_logging=True,
    # You can add other parameters here, e.g., 'base_url', 'output_log', 'log_path'
)

# --- Section 1: General Meraki Utilities (Organization and Network Level) ---

def list_all_networks(org_id: str) -> list[tuple[str, str]]:
    """
    What it does: Lists all networks within a specified Meraki organization.
    This is useful for dynamically getting network IDs.

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-organization-networks/

    Args:
        org_id (str): The ID of the organization.

    Returns:
        list[tuple[str, str]]: A list of tuples, where each tuple contains
                               (network_name, network_id). Returns an empty list on error.
    """
    print(f"\n--- Listing all networks for organization ID: {org_id} ---")
    try:
        networks = dashboard.organizations.getOrganizationNetworks(org_id)
        if networks:
            print(f"Found {len(networks)} networks in organization {org_id}.")
            for net in networks:
                print(f"  - Network Name: {net['name']}, ID: {net['id']}")
            return [(net['name'], net['id']) for net in networks]
        else:
            print(f"No networks found for organization {org_id}.")
            return []
    except meraki.APIError as e:
        print(f"Meraki API Error listing networks for organization {org_id}: {e}")
        print(f"  Hint: Check if the ORG_ID is correct and your API key has permissions for this organization.")
        return []
    except Exception as e:
        print(f"An unexpected error occurred listing networks for organization {org_id}: {e}")
        return []

def list_all_devices(org_id: str, network_id: str) -> list[tuple[str, str]]:
    """
    What it does: Lists all devices (e.g., MX, MS, MR) in a specified network.
    This helps in identifying device serial numbers and models.

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-organization-devices/

    Args:
        org_id (str): The ID of the organization.
        network_id (str): The ID of the network.

    Returns:
        list[tuple[str, str]]: A list of tuples, where each tuple contains
                               (device_serial, device_model). Returns an empty list on error.
    """
    print(f"\n--- Listing all devices for network ID: {network_id} in organization {org_id} ---")
    try:
        # 'total_pages='all'' ensures all devices are fetched, not just the first page.
        devices = dashboard.organizations.getOrganizationDevices(org_id, networkId=[network_id], total_pages='all')
        if devices:
            print(f"Found {len(devices)} devices in network {network_id}.")
            for dev in devices:
                print(f"  - Device Name: {dev.get('name', 'N/A')}, Model: {dev['model']}, Serial: {dev['serial']}")
            return [(dev['serial'], dev['model']) for dev in devices]
        else:
            print(f"No devices found in network {network_id}.")
            return []
    except meraki.APIError as e:
        print(f"Meraki API Error listing devices for network {network_id}: {e}")
        print(f"  Hint: Check if the NETWORK_ID is correct and your API key has permissions for this network.")
        return []
    except Exception as e:
        print(f"An unexpected error occurred listing devices for network {network_id}: {e}")
        return []

def list_all_clients(network_id: str) -> list[tuple[str, str, str]]:
    """
    What it does: Lists all clients (devices connected to the network) in a specified network.
    This can include wired and wireless clients.

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-clients/

    Args:
        network_id (str): The ID of the network.

    Returns:
        list[tuple[str, str, str]]: A list of tuples, where each tuple contains
                                    (client_id, client_description, client_mac). Returns an empty list on error.
    """
    print(f"\n--- Listing all clients for network ID: {network_id} ---")
    try:
        clients = dashboard.networks.getNetworkClients(network_id)
        if clients:
            print(f"Found {len(clients)} clients in network {network_id}.")
            for client in clients:
                # Using .get() with a default value prevents errors if a key is missing
                print(f"  - Client ID: {client['id']}, Description: {client.get('description', 'N/A')}, MAC: {client.get('mac', 'N/A')}")
            return [(client['id'], client.get('description', ''), client.get('mac', '')) for client in clients]
        else:
            print(f"No clients found in network {network_id}.")
            return []
    except meraki.APIError as e:
        print(f"Meraki API Error listing clients for network {network_id}: {e}")
        print(f"  Hint: Clients are often transient. Also, ensure the network has active devices and traffic.")
        return []
    except Exception as e:
        print(f"An unexpected error occurred listing clients for network {network_id}: {e}")
        return []

# --- Section 2: Wireless (MR) Device Actions ---

def list_active_ssids(network_id: str) -> list[tuple[int, str]]:
    """
    What it does: Lists all active (enabled) SSIDs (Wi-Fi networks) in a specified wireless network.

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-wireless-ssids/

    Args:
        network_id (str): The ID of the network.

    Returns:
        list[tuple[int, str]]: A list of tuples, where each tuple contains
                               (ssid_number, ssid_name) for active SSIDs. Returns an empty list on error.
    """
    print(f"\n--- Listing active SSIDs for network ID: {network_id} ---")
    try:
        ssids = dashboard.wireless.getNetworkWirelessSsids(network_id)
        active_ssids = [(ssid['number'], ssid['name']) for ssid in ssids if ssid.get('enabled')]
        if active_ssids:
            print(f"Found {len(active_ssids)} active SSIDs in network {network_id}.")
            for num, name in active_ssids:
                print(f"  - SSID Number: {num}, Name: {name}")
            return active_ssids
        else:
            print(f"No active SSIDs found in network {network_id}.")
            return []
    except meraki.APIError as e:
        print(f"Meraki API Error listing active SSIDs for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains Meraki MR (wireless) devices.")
        return []
    except Exception as e:
        print(f"An unexpected error occurred listing active SSIDs for network {network_id}: {e}")
        return []

def update_ssid_enabled_status_in_network(network_id: str, ssid_number: int, enabled_status: bool):
    """
    What it does: Updates whether a specific SSID is enabled or disabled in a Meraki network.

    Meraki API:
        - Get Network Wireless SSID: https://developer.cisco.com/meraki/api-v1/get-network-wireless-ssid/
        - Update Network Wireless SSID: https://developer.cisco.com/meraki/api-v1/update-network-wireless-ssid/

    Args:
        network_id (str): The ID of the network where the SSID status should be updated.
        ssid_number (int): The number of the SSID to update (e.g., 0 for SSID 1, 1 for SSID 2, etc.).
        enabled_status (bool): True to enable the SSID, False to disable it.
    """
    action = "enable" if enabled_status else "disable"
    print(f"\n--- Attempting to {action} SSID {ssid_number} in network: {network_id} ---")

    try:
        # First, get the current configuration of the SSID. This is good practice
        # to ensure you're only changing the specific parameter you intend to.
        current_ssid_config = dashboard.wireless.getNetworkWirelessSsid(network_id, ssid_number)
        
        # Modify the 'enabled' status
        current_ssid_config['enabled'] = enabled_status
        
        # Remove 'number' from the dictionary as it's passed as a positional argument
        # to the update function, not as part of the payload.
        params_to_update = current_ssid_config.copy()
        params_to_update.pop('number', None)

        # Update the SSID with the modified configuration
        dashboard.wireless.updateNetworkWirelessSsid(network_id, ssid_number, **params_to_update)
        print(f"Successfully {action}d SSID {ssid_number} in network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error {action}ing SSID {ssid_number} in network {network_id}: {e}")
        print(f"  Hint: Check if the SSID number is correct and exists in the network.")
    except Exception as e:
        print(f"An unexpected error occurred while {action}ing SSID {ssid_number} in network {network_id}: {e}")

def change_ssid_psk(network_id: str, ssid_number: int, new_psk: str):
    """
    What it does: Changes the Pre-Shared Key (PSK) of a specific SSID in a given Meraki network.
    It first validates if the SSID is configured for PSK authentication.

    Meraki API:
        - Get Network Wireless SSID: https://developer.cisco.com/meraki/api-v1/get-network-wireless-ssid/
        - Update Network Wireless SSID: https://developer.cisco.com/meraki/api-v1/update-network-wireless-ssid/

    Args:
        network_id (str): The ID of the network where the SSID's PSK should be updated.
        ssid_number (int): The number of the SSID to update (e.g., 0 for SSID 1).
        new_psk (str): The new Pre-Shared Key to set for the SSID.
    """
    print(f"\n--- Attempting to change PSK for SSID {ssid_number} in network: {network_id} ---")

    try:
        current_ssid_config = dashboard.wireless.getNetworkWirelessSsid(network_id, ssid_number)
        
        auth_mode = current_ssid_config.get('authMode')
        # Check if the SSID is configured for PSK before attempting to change it.
        if auth_mode not in ['psk', 'wpa-psk']:
            print(f"SSID {ssid_number} ('{current_ssid_config.get('name', 'N/A')}') in network {network_id} is configured with authMode '{auth_mode}'. "
                  f"PSK is not applicable for this authentication mode. Update aborted.")
            return

        current_ssid_config['psk'] = new_psk
        
        # Remove 'number' from the dictionary as it's passed as a positional argument
        params_to_update = current_ssid_config.copy()
        params_to_update.pop('number', None)

        dashboard.wireless.updateNetworkWirelessSsid(network_id, ssid_number, **params_to_update)
        print(f"Successfully changed PSK for SSID {ssid_number} ('{current_ssid_config.get('name', 'N/A')}') in network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error changing PSK for SSID {ssid_number} in network {network_id}: {e}")
        print(f"  Hint: PSK requirements (length, complexity) must be met. Check Meraki documentation.")
    except Exception as e:
        print(f"An unexpected error occurred while changing PSK for SSID {ssid_number} in network {network_id}: {e}")

# --- Section 3: Switching (MS) Device Actions ---

def list_port_vlan_membership(org_id: str, network_id: str) -> list[dict]:
    """
    What it does: Lists port VLAN membership, grouped by switch, for all switches in a network.
    Each entry represents a switch and contains its name, serial, and a list of all its ports with their VLAN details.

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-organization-switch-ports-by-switch/

    Args:
        org_id (str): The ID of the organization.
        network_id (str): The ID of the network.

    Returns:
        list[dict]: A list of dictionaries, where each dictionary represents a switch
                    and contains 'switchName', 'switchSerial', and a 'ports' key
                    holding a list of port dictionaries. Returns an empty list on error.
    """
    print(f"\n--- Fetching port VLAN membership for network {network_id} in organization {org_id} ---")
    
    switches_with_port_details = []
    try:
        # 'total_pages='all'' ensures all switch ports are fetched.
        raw_switches_data = dashboard.switch.getOrganizationSwitchPortsBySwitch(
            org_id,
            networkId=[network_id],
            total_pages='all'
        )
        
        if not raw_switches_data:
            print(f"No switches or port information found for network {network_id}.")
            return []

        for switch in raw_switches_data:
            switch_name = switch.get('name', 'N/A')
            switch_serial = switch.get('serial', 'N/A')
            
            current_switch_ports = []
            for port in switch.get('ports', []):
                current_switch_ports.append({
                    'portId': port.get('portId', 'N/A'),
                    'portName': port.get('name', ''),
                    'vlan': port.get('vlan', 'N/A'), # Access VLAN for access ports
                    'portType': port.get('type', 'N/A'), # 'access' or 'trunk'
                    'allowedVlan': port.get('allowedVlans', 'N/A'), # Allowed VLANs for trunk ports
                    'enabled': port.get('enabled', False),
                    'poeEnabled': port.get('poeEnabled', False)
                })
            
            switches_with_port_details.append({
                'switchName': switch_name,
                'switchSerial': switch_serial,
                'ports': current_switch_ports
            })
        
        print(f"Successfully retrieved details for {len(switches_with_port_details)} switches.")
        for switch_info in switches_with_port_details:
            print(f"  Switch: {switch_info['switchName']} (Serial: {switch_info['switchSerial']})")
            for port in switch_info['ports']:
                print(f"    Port {port['portId']} ({port['portName']}): Type={port['portType']}, VLAN={port['vlan']}, Enabled={port['enabled']}")
        return switches_with_port_details

    except meraki.APIError as e:
        print(f"Meraki API Error fetching port VLAN membership for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains Meraki MS (switch) devices.")
        return []
    except Exception as e:
        print(f"An unexpected error occurred fetching port VLAN membership for network {network_id}: {e}")
        return []

def update_vlan_membership(serial: str, port_id: str, new_vlan_id: int):
    """
    What it does: Updates the VLAN membership of a specific switch port on a Meraki switch.
    This function retrieves the current port configuration, modifies the VLAN ID,
    and then applies the updated configuration. This is typically for 'access' ports.

    Meraki API:
        - Get Device Switch Port: https://developer.cisco.com/meraki/api-v1/get-device-switch-port/
        - Update Device Switch Port: https://developer.cisco.com/meraki/api-v1/update-device-switch-port/

    Args:
        serial (str): The serial number of the switch device.
        port_id (str): The ID of the port to update (e.g., "1", "2", etc.).
        new_vlan_id (int): The new VLAN ID to set for the port (e.g., 10, 20).
                           This will typically make it an 'access' port for this VLAN.
    """
    print(f"\n--- Attempting to update VLAN membership for port {port_id} on device {serial} to VLAN {new_vlan_id} ---")

    try:
        current_port_config = dashboard.switch.getDeviceSwitchPort(serial, port_id)
        
        # The 'vlan' parameter expects a string, even if it's a number.
        current_port_config["vlan"] = str(new_vlan_id) 
        current_port_config["type"] = "access" # Ensure it's an access port for this VLAN assignment

        # Remove 'portId' as it's passed as a positional argument to the update function.
        params_to_update = current_port_config.copy()
        params_to_update.pop('portId', None)
        
        dashboard.switch.updateDeviceSwitchPort(serial, port_id, **params_to_update)
        print(f"Successfully updated VLAN membership for port {port_id} on device {serial} to VLAN {new_vlan_id}.")

    except meraki.APIError as e:
        print(f"Meraki API Error updating VLAN membership for port {port_id} on device {serial}: {e}")
        print(f"  Hint: Check if the serial and port_id are correct. Ensure the VLAN ID exists in the network.")
    except Exception as e:
        print(f"An unexpected error occurred while updating VLAN membership for port {port_id} on device {serial}: {e}")

# --- Section 4: Security Appliance (MX) Actions ---

def list_content_filtering_settings(network_id: str) -> dict | None:
    """
    What it does: Retrieves the current content filtering settings (blocked URL categories and patterns)
    for a specified Meraki network appliance (MX device).

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-content-filtering/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        dict | None: A dictionary containing the current content filtering settings
                     ('blockedUrlCategories', 'allowedUrlPatterns', 'blockedUrlPatterns'),
                     or None if an error occurs during retrieval.
    """
    print(f"\n--- Retrieving content filtering settings for network {network_id} ---")
    try:
        current_config = dashboard.appliance.getNetworkApplianceContentFiltering(network_id)
        
        settings = {
            'blockedUrlCategories': current_config.get('blockedUrlCategories', []),
            'allowedUrlPatterns': current_config.get('allowedUrlPatterns', []),
            'blockedUrlPatterns': current_config.get('blockedUrlPatterns', [])
        }
        print(f"Successfully retrieved content filtering settings for network {network_id}.")
        print(f"  Blocked Categories: {[cat.get('name', cat.get('id')) for cat in settings['blockedUrlCategories']]}")
        print(f"  Allowed Patterns: {settings['allowedUrlPatterns']}")
        print(f"  Blocked Patterns: {settings['blockedUrlPatterns']}")
        return settings
    except meraki.APIError as e:
        print(f"Meraki API Error retrieving content filtering settings for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device.")
        return None
    except Exception as e:
        print(f"An unexpected error occurred while retrieving content filtering settings for network {network_id}: {e}")
        return None

def append_content_filtering_settings(
    network_id: str,
    blocked_categories: list[str] = None,
    allowed_patterns: list[str] = None,
    blocked_patterns: list[str] = None
) -> None:
    """
    What it does: Appends new content filtering categories and URL patterns to the existing configuration
    for a Meraki network appliance. Duplicate entries will be automatically handled (kept unique).

    Meraki API:
        - Get Network Appliance Content Filtering: https://developer.cisco.com/meraki/api-v1/get-network-appliance-content-filtering/
        - Update Network Appliance Content Filtering: https://developer.cisco.com/meraki/api-v1/update-network-appliance-content-filtering/

    Args:
        network_id (str): The ID of the Meraki network.
        blocked_categories (list[str], optional): List of blocked URL category IDs to append.
                                             If None, existing blocked categories remain unchanged.
                                             Example: ['1', '2'] (where '1' and '2' are category IDs)
        allowed_patterns (list[str], optional): List of allowed URL patterns to append.
                                           If None, existing allowed patterns remain unchanged.
                                           Example: ['*google.com/*', 'cisco.com']
        blocked_patterns (list[str], optional): List of blocked URL patterns to append.
                                           If None, existing blocked patterns remain unchanged.
                                           Example: ['*facebook.com/*', 'youtube.com']
    """
    print(f"\n--- Attempting to APPEND content filtering settings for network {network_id} ---")

    try:
        current_config = dashboard.appliance.getNetworkApplianceContentFiltering(network_id)
        
        # Extract current blocked category IDs. The API returns a list of dictionaries,
        # but the update expects a list of strings (IDs).
        current_blocked_categories = [
            cat.get('id') for cat in current_config.get('blockedUrlCategories', []) if cat and cat.get('id')
        ]
        current_allowed_patterns = current_config.get('allowedUrlPatterns', [])
        current_blocked_patterns = current_config.get('blockedUrlPatterns', [])

        # Combine existing with new, ensuring uniqueness using sets
        combined_blocked_categories = current_blocked_categories + (blocked_categories if blocked_categories is not None else [])
        final_blocked_categories = list(set([str(item) for item in combined_blocked_categories if item is not None]))

        combined_allowed_patterns = current_allowed_patterns + (allowed_patterns if allowed_patterns is not None else [])
        final_allowed_patterns = list(set([str(item) for item in combined_allowed_patterns if item is not None]))

        combined_blocked_patterns = current_blocked_patterns + (blocked_patterns if blocked_patterns is not None else [])
        final_blocked_patterns = list(set([str(item) for item in combined_blocked_patterns if item is not None]))

        dashboard.appliance.updateNetworkApplianceContentFiltering(
            network_id,
            blockedUrlCategories=final_blocked_categories,
            allowedUrlPatterns=final_allowed_patterns,
            blockedUrlPatterns=final_blocked_patterns
        )
        print(f"Content filtering configuration successfully APPENDED for network {network_id}.")
        print(f"  New Blocked Categories: {final_blocked_categories}")
        print(f"  New Allowed Patterns: {final_allowed_patterns}")
        print(f"  New Blocked Patterns: {final_blocked_patterns}")
    except meraki.APIError as e:
        print(f"Meraki API Error appending content filtering configuration for network {network_id}: {e}")
        print(f"  Hint: Ensure category IDs are valid. Patterns should follow Meraki's URL pattern syntax.")
        raise # Re-raise the exception for further handling if needed
    except Exception as e:
        print(f"An unexpected error occurred appending content filtering configuration for network {network_id}: {e}")
        raise

def overwrite_content_filtering_settings(
    network_id: str,
    blocked_categories: list[str] = None,
    allowed_patterns: list[str] = None,
    blocked_patterns: list[str] = None
) -> None:
    """
    What it does: Overwrites content filtering categories and URL patterns with the provided lists
    for a Meraki network appliance. If a list is provided as `[]` (empty list), it will clear
    the corresponding setting. If `None` is provided, the existing setting for that type
    (categories, allowed patterns, or blocked patterns) will remain unchanged.

    Meraki API:
        - Get Network Appliance Content Filtering: https://developer.cisco.com/meraki/api-v1/get-network-appliance-content-filtering/
        - Update Network Appliance Content Filtering: https://developer.cisco.com/meraki/api-v1/update-network-appliance-content-filtering/

    Args:
        network_id (str): The ID of the Meraki network.
        blocked_categories (list[str], optional): List of blocked URL category IDs to set.
                                             If None, existing blocked categories remain unchanged.
                                             If an empty list `[]`, existing blocked categories will be cleared.
        allowed_patterns (list[str], optional): List of allowed URL patterns to set.
                                           If None, existing allowed patterns remain unchanged.
                                           If an empty list `[]`, existing allowed patterns will be cleared.
        blocked_patterns (list[str], optional): List of blocked URL patterns to set.
                                           If None, existing blocked patterns remain unchanged.
                                           If an empty list `[]`, existing blocked patterns will be cleared.
    """
    print(f"\n--- Attempting to OVERWRITE content filtering settings for network {network_id} ---")

    try:
        # Get current settings to preserve any not explicitly provided for overwrite (i.e., if 'None' is passed)
        current_config = dashboard.appliance.getNetworkApplianceContentFiltering(network_id)
        
        current_blocked_categories_ids = [
            cat.get('id') for cat in current_config.get('blockedUrlCategories', []) if cat and cat.get('id')
        ]
        
        # Use provided lists. If 'None' is provided, fall back to current settings.
        # If an empty list `[]` is provided, it will effectively clear the setting.
        final_blocked_categories = blocked_categories if blocked_categories is not None else current_blocked_categories_ids
        final_allowed_patterns = allowed_patterns if allowed_patterns is not None else current_config.get('allowedUrlPatterns', [])
        final_blocked_patterns = blocked_patterns if blocked_patterns is not None else current_config.get('blockedUrlPatterns', [])

        # Ensure unique items and correct type (list of strings for patterns, list of category IDs for categories)
        final_blocked_categories = list(set([str(item) for item in final_blocked_categories if item is not None]))
        final_allowed_patterns = list(set([str(item) for item in final_allowed_patterns if item is not None]))
        final_blocked_patterns = list(set([str(item) for item in final_blocked_patterns if item is not None]))

        dashboard.appliance.updateNetworkApplianceContentFiltering(
            network_id,
            blockedUrlCategories=final_blocked_categories,
            allowedUrlPatterns=final_allowed_patterns,
            blockedUrlPatterns=final_blocked_patterns
        )
        print(f"Content filtering configuration successfully OVERWRITTEN for network {network_id}.")
        print(f"  Final Blocked Categories: {final_blocked_categories}")
        print(f"  Final Allowed Patterns: {final_allowed_patterns}")
        print(f"  Final Blocked Patterns: {final_blocked_patterns}")
    except meraki.APIError as e:
        print(f"Meraki API Error overwriting content filtering configuration for network {network_id}: {e}")
        print(f"  Hint: Ensure category IDs are valid. Patterns should follow Meraki's URL pattern syntax.")
        raise
    except Exception as e:
        print(f"An unexpected error occurred overwriting content filtering configuration for network {network_id}: {e}")
        raise

def get_ids_settings(network_id: str) -> dict | None:
    """
    What it does: Retrieves the security intrusion (IDS/IPS) settings for a specified Meraki network appliance (MX device).

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-security-intrusion/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        dict | None: A dictionary containing the current security intrusion settings,
                     or None if an error occurs during retrieval.
    """
    print(f"\n--- Retrieving security intrusion (IDS/IPS) settings for network {network_id} ---")
    try:
        settings = dashboard.appliance.getNetworkApplianceSecurityIntrusion(network_id)
        print(f"Successfully retrieved security intrusion settings for network {network_id}.")
        print(f"  Mode: {settings.get('mode')}")
        print(f"  Ruleset: {settings.get('idsRulesets')}")
        print(f"  Protected Networks: {settings.get('protectedNetworks')}")
        return settings
    except meraki.APIError as e:
        print(f"Meraki API Error retrieving security intrusion settings for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device.")
        return None
    except Exception as e:
        print(f"An unexpected error occurred while retrieving security intrusion settings for network {network_id}: {e}")
        return None

def update_network_appliance_ids_ips_settings(
    network_id: str,
    mode: str,
    ids_ruleset: str = None
) -> None:
    """
    What it does: Updates the Intrusion Detection System (IDS) / Intrusion Prevention System (IPS) settings
    for a specified Meraki network appliance.

    Meraki API: https://developer.cisco.com/meraki/api-v1/update-network-appliance-security-intrusion/

    Args:
        network_id (str): The ID of the Meraki network.
        mode (str): The intrusion detection mode. Accepted values: 'disabled', 'detection', 'prevention'.
        ids_ruleset (str, optional): The rule set to apply if mode is 'detection' or 'prevention'.
                                     Accepted values: 'connectivity', 'balanced', 'security'.
                                     Required if mode is 'detection' or 'prevention' and not explicitly provided,
                                     in which case it attempts to use the current ruleset.

    Raises:
        ValueError: If an invalid mode or ruleset is provided, or if ruleset is missing when required.
        meraki.APIError: If there's an error updating the configuration via the Meraki API.
    """
    valid_modes = ['disabled', 'detection', 'prevention']
    valid_rulesets = ['connectivity', 'balanced', 'security']

    if mode not in valid_modes:
        raise ValueError(f"Invalid mode '{mode}'. Must be one of: {', '.join(valid_modes)}")

    payload = {'mode': mode}

    if mode in ['detection', 'prevention']:
        if ids_ruleset is None:
            print(f"Mode '{mode}' requires an 'ids_ruleset'. Attempting to fetch current ruleset...")
            try:
                current_settings = dashboard.appliance.getNetworkApplianceSecurityIntrusion(network_id)
                current_ids_ruleset = current_settings.get('idsRulesets')
                if current_ids_ruleset and current_ids_ruleset in valid_rulesets:
                    ids_ruleset = current_ids_ruleset
                    print(f"Using current ruleset '{ids_ruleset}' for mode '{mode}'.")
                else:
                    raise ValueError(f"Mode '{mode}' requires an 'ids_ruleset' and could not fetch current settings. Please provide one of: {', '.join(valid_rulesets)}")
            except meraki.APIError as e:
                raise ValueError(f"Mode '{mode}' requires an 'ids_ruleset' and could not fetch current settings: {e}. Please provide one of: {', '.join(valid_rulesets)}")
        
        if ids_ruleset not in valid_rulesets:
            raise ValueError(f"Invalid ids_ruleset '{ids_ruleset}'. Must be one of: {', '.join(valid_rulesets)}")
        payload['idsRulesets'] = ids_ruleset

    print(f"\n--- Attempting to update IDS/IPS settings for network {network_id} to mode '{mode}'" +
          (f" with ruleset '{ids_ruleset}'" if ids_ruleset else "") + " ---")

    try:
        dashboard.appliance.updateNetworkApplianceSecurityIntrusion(network_id, **payload)
        print(f"Successfully updated IDS/IPS settings for network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error updating IDS/IPS settings for network {network_id}: {e}")
        print(f"  Hint: Check the API documentation for valid combinations of mode and ruleset.")
        raise
    except Exception as e:
        print(f"An unexpected error occurred while updating IDS/IPS settings for network {network_id}: {e}")
        raise

def get_l3_firewall_rules(network_id: str) -> dict | None:
    """
    What it does: Retrieves the Layer 3 firewall rules for a specified Meraki network appliance (MX device).

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-firewall-l3-firewall-rules/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        dict | None: A dictionary containing the L3 firewall rules and syslogDefaultRule,
                           or None if an error occurs during retrieval.
    """
    print(f"\n--- Retrieving L3 firewall rules for network {network_id} ---")
    try:
        rules_config = dashboard.appliance.getNetworkApplianceFirewallL3FirewallRules(network_id)
        print(f"Successfully retrieved L3 firewall rules for network {network_id}.")
        for i, rule in enumerate(rules_config.get('rules', [])):
            print(f"  Rule {i+1}: {rule.get('policy')} {rule.get('protocol')} from {rule.get('srcCidr')} to {rule.get('destCidr')} on port {rule.get('destPort')}")
        print(f"  Syslog Default Rule: {rules_config.get('syslogDefaultRule')}")
        return rules_config
    except meraki.APIError as e:
        print(f"Meraki API Error retrieving L3 firewall rules for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device.")
        return None
    except Exception as e:
        print(f"An unexpected error occurred while retrieving L3 firewall rules for network {network_id}: {e}")
        return None

def update_l3_firewall_rules(network_id: str, rules: list[dict], syslog_default_rule: bool = None) -> None:
    """
    What it does: Updates the Layer 3 firewall rules for a specified Meraki network appliance.
    This function OVERWRITES existing rules with the provided list of rules.

    Meraki API: https://developer.cisco.com/meraki/api-v1/update-network-appliance-firewall-l3-firewall-rules/

    Args:
        network_id (str): The ID of the Meraki network.
        rules (list[dict]): An ordered array of the L3 firewall rules. Each rule is a dictionary.
                            Example:
                            [
                                {
                                    "comment": "Allow HTTP to Web Server",
                                    "policy": "allow",
                                    "protocol": "tcp",
                                    "srcPort": "Any",
                                    "srcCidr": "Any",
                                    "destPort": "80",
                                    "destCidr": "192.168.1.10",
                                    "syslogEnabled": False
                                }
                            ]
        syslog_default_rule (bool, optional): Log the special default rule (boolean value - enable only if a syslog server is configured).
    """
    print(f"\n--- Attempting to update L3 firewall rules for network {network_id} ---")
    payload = {'rules': rules}
    if syslog_default_rule is not None:
        payload['syslogDefaultRule'] = syslog_default_rule

    try:
        dashboard.appliance.updateNetworkApplianceFirewallL3FirewallRules(network_id, **payload)
        print(f"Successfully updated L3 firewall rules for network {network_id}.")
        print(f"  Updated with {len(rules)} rules.")
    except meraki.APIError as e:
        print(f"Meraki API Error updating L3 firewall rules for network {network_id}: {e}")
        print(f"  Hint: Ensure rule syntax is correct (policy, protocol, CIDR, ports).")
        raise
    except Exception as e:
        print(f"An unexpected error occurred while updating L3 firewall rules for network {network_id}: {e}")
        raise

def get_l7_firewall_rules(network_id: str) -> dict | None:
    """
    What it does: Retrieves the Layer 7 firewall rules for a specified Meraki network appliance (MX device).

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-firewall-l7-firewall-rules/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        dict | None: A dictionary containing the L7 firewall rules,
                           or None if an error occurs during retrieval.
    """
    print(f"\n--- Retrieving L7 firewall rules for network {network_id} ---")
    try:
        rules_config = dashboard.appliance.getNetworkApplianceFirewallL7FirewallRules(network_id)
        print(f"Successfully retrieved L7 firewall rules for network {network_id}.")
        for i, rule in enumerate(rules_config.get('rules', [])):
            print(f"  Rule {i+1}: {rule.get('policy')} for {rule.get('value')} (Type: {rule.get('type')})")
        return rules_config
    except meraki.APIError as e:
        print(f"Meraki API Error retrieving L7 firewall rules for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device.")
        return None
    except Exception as e:
        print(f"An unexpected error occurred while retrieving L7 firewall rules for network {network_id}: {e}")
        return None

def update_l7_firewall_rules(network_id: str, rules: list[dict]) -> None:
    """
    What it does: Updates the Layer 7 firewall rules for a specified Meraki network appliance.
    This function OVERWRITES existing rules with the provided list of rules.

    Meraki API: https://developer.cisco.com/meraki/api-v1/update-network-appliance-firewall-l7-firewall-rules/

    Args:
        network_id (str): The ID of the Meraki network.
        rules (list[dict]): An ordered array of the MX L7 firewall rules. Each rule is a dictionary.
                            Example:
                            [
                                {
                                    "policy": "deny",
                                    "type": "host",
                                    "value": "youtube.com"
                                },
                                {
                                    "policy": "allow",
                                    "type": "applicationCategory",
                                    "value": "Office applications"
                                }
                            ]
    """
    print(f"\n--- Attempting to update L7 firewall rules for network {network_id} ---")
    payload = {'rules': rules}

    try:
        dashboard.appliance.updateNetworkApplianceFirewallL7FirewallRules(network_id, **payload)
        print(f"Successfully updated L7 firewall rules for network {network_id}.")
        print(f"  Updated with {len(rules)} rules.")
    except meraki.APIError as e:
        print(f"Meraki API Error updating L7 firewall rules for network {network_id}: {e}")
        print(f"  Hint: Ensure rule syntax is correct (policy, type, value).")
        raise
    except Exception as e:
        print(f"An unexpected error occurred while updating L7 firewall rules for network {network_id}: {e}")
        raise

def get_network_appliance_vlans(network_id: str) -> list[dict] | None:
    """
    What it does: Retrieves all VLANs configured for a specified Meraki network appliance (MX device).

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-vlans/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        list[dict] | None: A list of dictionaries, where each dictionary represents a VLAN,
                           or None if an error occurs during retrieval.
    """
    print(f"\n--- Retrieving VLANs for network {network_id} ---")
    try:
        vlans = dashboard.appliance.getNetworkApplianceVlans(network_id)
        if vlans:
            print(f"Successfully retrieved {len(vlans)} VLANs for network {network_id}.")
            for vlan in vlans:
                print(f"  VLAN ID: {vlan.get('id')}, Name: {vlan.get('name')}, Subnet: {vlan.get('subnet')}, Appliance IP: {vlan.get('applianceIp')}")
            return vlans
        else:
            print(f"No VLANs found for network {network_id}.")
            return []
    except meraki.APIError as e:
        print(f"Meraki API Error retrieving VLANs for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device and VLANs are enabled.")
        return None
    except Exception as e:
        print(f"An unexpected error occurred while retrieving VLANs for network {network_id}: {e}")
        return None

def delete_network_appliance_vlan(network_id: str, vlan_id: str) -> None:
    """
    What it does: Deletes a specific VLAN from a Meraki network appliance.

    Meraki API: https://developer.cisco.com/meraki/api-v1/delete-network-appliance-vlan/

    Args:
        network_id (str): The ID of the Meraki network.
        vlan_id (str): The ID of the VLAN to delete.
    """
    print(f"\n--- Attempting to delete VLAN {vlan_id} from network {network_id} ---")
    try:
        dashboard.appliance.deleteNetworkApplianceVlan(network_id, vlan_id)
        print(f"Successfully deleted VLAN {vlan_id} from network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error deleting VLAN {vlan_id} from network {network_id}: {e}")
        print(f"  Hint: VLAN might not exist, or it's currently in use (e.g., by a static route, DHCP scope).")
    except Exception as e:
        print(f"An unexpected error occurred while deleting VLAN {vlan_id} from network {network_id}: {e}")

def create_network_appliance_vlan(network_id: str, vlan_config: dict) -> None:
    """
    What it does: Creates a new VLAN on a Meraki network appliance using the provided configuration.

    Meraki API: https://developer.cisco.com/meraki/api-v1/create-network-appliance-vlan/

    Args:
        network_id (str): The ID of the Meraki network.
        vlan_config (dict): A dictionary containing the VLAN configuration.
                            Must include 'id' (VLAN ID), 'name', 'subnet', and 'applianceIp'.
                            Example:
                            {
                                "id": "100",
                                "name": "New_VLAN_100",
                                "subnet": "10.0.100.0/24",
                                "applianceIp": "10.0.100.1"
                            }
    """
    vlan_id_for_log = vlan_config.get('id', 'N/A')
    vlan_name_for_log = vlan_config.get('name', 'N/A')
    print(f"\n--- Attempting to create VLAN '{vlan_name_for_log}' (ID: {vlan_id_for_log}) on network {network_id} ---")
    
    # Required parameters for createNetworkApplianceVlan
    required_params = ['id', 'name', 'subnet', 'applianceIp']
    if not all(key in vlan_config for key in required_params):
        print(f"Error: Missing required parameters ({', '.join(required_params)}) for VLAN creation. Skipping VLAN {vlan_id_for_log}.")
        return

    # Filter out read-only parameters or parameters not allowed in create API call.
    # 'groupPolicyId' might need special handling if cloning policies too, but for simple creation, it's often omitted.
    params_to_create = {
        k: v for k, v in vlan_config.items()
        if k not in ['networkId', 'url'] # These are usually read-only or derived
    }
    
    # Ensure vlanId is an integer if present, as API expects integer for vlanId
    # The API documentation for createNetworkApplianceVlan actually expects 'id' as a string,
    # but some other VLAN-related calls might expect an integer. Let's stick to string for consistency
    # with the API docs for 'create', but keep this note.
    # if 'id' in params_to_create:
    #     try:
    #         params_to_create['id'] = int(params_to_create['id'])
    #     except (ValueError, TypeError):
    #         print(f"Warning: VLAN ID '{params_to_create['id']}' for VLAN '{vlan_name_for_log}' is not a valid integer. Meraki will assign one if 'id' is omitted or invalid.")
    #         # If 'id' is invalid, consider removing it to let Meraki assign, or raise an error.
    #         # For this example, we'll assume the user provides a valid 'id' string.

    try:
        dashboard.appliance.createNetworkApplianceVlan(network_id, **params_to_create)
        print(f"Successfully created VLAN '{vlan_name_for_log}' (ID: {vlan_id_for_log}) on network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error creating VLAN '{vlan_name_for_log}' (ID: {vlan_id_for_log}) on network {network_id}: {e}")
        print(f"  Hint: Check if the VLAN ID is already in use, or if the subnet/appliance IP conflicts with existing configurations.")
    except Exception as e:
        print(f"An unexpected error occurred while creating VLAN '{vlan_name_for_log}' (ID: {vlan_id_for_log}) on network {network_id}: {e}")

def clone_vlans_between_networks(source_network_id: str, destination_network_id: str):
    """
    What it does: Clones all VLAN configurations from a source Meraki network to a destination Meraki network.
    This involves:
    1. Retrieving all VLANs from the source network.
    2. Deleting all existing VLANs on the destination network (WARNING: Destructive!).
    3. Recreating the source VLANs on the destination network.

    Args:
        source_network_id (str): The ID of the source network.
        destination_network_id (str): The ID of the destination network.
    """
    print(f"\n--- Cloning VLANs from {source_network_id} to {destination_network_id} ---")
    print("WARNING: This operation will DELETE ALL existing VLANs on the DESTINATION network "
          f"({destination_network_id}) before creating new ones. Proceed with caution!")
    
    # Add a confirmation step for safety in a real script.
    # For this example, we'll proceed directly.

    # 1. Get VLANs from the source network
    source_vlans = get_network_appliance_vlans(source_network_id)
    if not source_vlans:
        print(f"No VLANs found in source network {source_network_id} or an error occurred. Aborting VLAN clone.")
        return

    # 2. Delete existing VLANs on the destination network
    destination_vlans = get_network_appliance_vlans(destination_network_id)
    if destination_vlans:
        print(f"Deleting {len(destination_vlans)} existing VLANs from destination network {destination_network_id}...")
        for vlan in destination_vlans:
            delete_network_appliance_vlan(destination_network_id, str(vlan['id']))
            time.sleep(1) # Small delay to avoid hitting API limits too quickly
        print("Finished deleting existing VLANs on destination network.")
    else:
        print("No existing VLANs found on destination network to delete.")

    # 3. Create VLANs on the destination network
    print(f"Creating {len(source_vlans)} VLANs on destination network {destination_network_id}...")
    for vlan_config in source_vlans:
        # The 'id' field is required for creation, and it should be a string.
        # Ensure 'id' is present and correctly formatted.
        vlan_config_for_creation = {
            k: v for k, v in vlan_config.items() if k in ['id', 'name', 'subnet', 'applianceIp', 'groupPolicyId', 'vpnNatSubnet']
        }
        create_network_appliance_vlan(destination_network_id, vlan_config_for_creation)
        time.sleep(1) # Small delay to avoid hitting API limits too quickly

    print(f"\n--- Finished cloning VLANs to {destination_network_id} ---")


def update_sdwan_traffic_shaping(network_id: str, settings: dict):
    """
    What it does: Updates SD-WAN and traffic shaping policies for a network appliance.
    This function is a placeholder to show where such functionality would go.
    The actual implementation requires a detailed 'settings' dictionary
    conforming to the Meraki API schema.

    Meraki API: https://developer.cisco.com/meraki/api-v1/update-network-appliance-traffic-shaping/

    Args:
        network_id (str): The ID of the network.
        settings (dict): A dictionary containing the traffic shaping settings to apply.
                         Refer to Meraki API documentation for the exact structure.
                         Example:
                         {
                             "defaultRules": [
                                 {"definitions": [{"type": "application", "value": "bittorrent"}], "dscpTag": 46, "priority": "high"},
                                 {"definitions": [{"type": "applicationCategory", "value": "Video streaming"}], "dscpTag": 26, "priority": "normal"}
                             ],
                             "trafficShapingEnabled": True
                         }
    """
    print(f"\n--- SD-WAN Traffic Shaping update for network {network_id} ---")
    print("This function is currently a placeholder and needs implementation.")
    print("To implement, you would call `dashboard.appliance.updateNetworkApplianceTrafficShaping(network_id, **settings)`")
    print("Ensure the 'settings' dictionary strictly follows the API schema.")
    # Example of how it would be called (uncomment and replace `settings` with actual payload):
    # try:
    #     dashboard.appliance.updateNetworkApplianceTrafficShaping(network_id, **settings)
    #     print(f"Successfully updated SD-WAN traffic shaping for network {network_id}.")
    # except meraki.APIError as e:
    #     print(f"Meraki API Error updating SD-WAN traffic shaping for network {network_id}: {e}")
    # except Exception as e:
    #     print(f"An unexpected error occurred while updating SD-WAN traffic shaping for network {network_id}: {e}")
    

def update_fixed_ip_assignments_from_csv(network_id: str):
    """
    What it does: Reads fixed IP assignments from a CSV file named '<network_id>.csv' and
    updates the corresponding VLANs in the network appliance.
    For each VLAN specified in the CSV, its fixedIpAssignments will be overwritten
    with the entries from the CSV.

    The CSV file should have columns: 'vlan_id', 'mac_address', 'ip', 'name'.
    Example CSV content:
    vlan_id,mac_address,ip,name
    10,00:11:22:33:44:55,10.0.10.100,Printer-1
    10,AA:BB:CC:DD:EE:FF,10.0.10.101,Server-A
    20,11:22:33:44:55:66,10.0.20.50,Camera-1

    Meraki API:
        - Get Network Appliance VLAN: https://developer.cisco.com/meraki/api-v1/get-network-appliance-vlan/
        - Update Network Appliance VLAN: https://developer.cisco.com/meraki/api-v1/update-network-appliance-vlan/

    Args:
        network_id (str): The ID of the network.
    """
    filename = f"{network_id}.csv"
    vlan_ip_map = defaultdict(dict) # Use defaultdict to group assignments by VLAN ID

    print(f"\n--- Reading fixed IP assignments from {filename} for network {network_id} ---")
    try:
        with open(filename, newline='') as csvfile:
            reader = csv.DictReader(csvfile)
            for row in reader:
                vlan_id = row['vlan_id']
                mac = row['mac_address']
                vlan_ip_map[vlan_id][mac] = {
                    "ip": row['ip'],
                    "name": row['name']
                }
        print(f"Successfully read {sum(len(assignments) for assignments in vlan_ip_map.values())} fixed IP assignments for {len(vlan_ip_map)} VLAN(s).")
    except FileNotFoundError:
        print(f"Error: CSV file '{filename}' not found. Please create it with the required format. Aborting update.")
        return
    except KeyError as e:
        print(f"Error: Missing expected column '{e}' in CSV file '{filename}'. Ensure columns 'vlan_id', 'mac_address', 'ip', 'name' exist. Aborting update.")
        return
    except Exception as e:
        print(f"Error reading CSV file '{filename}': {e}. Aborting update.")
        return

    for vlan_id, fixed_ip_assignments in vlan_ip_map.items():
        print(f"Updating VLAN {vlan_id} in network {network_id} with {len(fixed_ip_assignments)} fixed IP assignment(s)...")
        try:
            # Get current VLAN config to preserve other settings (e.g., subnet, applianceIp)
            vlan_config = dashboard.appliance.getNetworkApplianceVlan(network_id, vlan_id)
            vlan_config['fixedIpAssignments'] = fixed_ip_assignments # Overwrite fixed IP assignments
            
            # Filter out parameters that cannot be updated or are read-only
            params = {k: v for k, v in vlan_config.items() if k not in ['id', 'networkId', 'interfaceId', 'url']}
            
            dashboard.appliance.updateNetworkApplianceVlan(network_id, vlan_id, **params)
            print(f"Successfully updated VLAN {vlan_id} with fixed IP assignment(s).")
        except meraki.APIError as e:
            print(f"Meraki API Error updating VLAN {vlan_id} for network {network_id}: {e}")
            print(f"  Hint: Check if VLAN {vlan_id} exists. Ensure MAC addresses and IPs are valid and unique within the VLAN.")
        except Exception as e:
            print(f"An unexpected error occurred while updating VLAN {vlan_id} for network {network_id}: {e}")

def export_fixed_ip_assignments_to_csv(network_id: str):
    """
    What it does: Exports all fixed IP assignments from all VLANs in the given network to a CSV file.
    Each row contains: vlan_id, mac_address, ip, name.
    The CSV filename is the network_id. Also prints the results to the console.

    Meraki API:
        - Get Network Appliance VLANs: https://developer.cisco.com/meraki/api-v1/get-network-appliance-vlans/

    Args:
        network_id (str): The ID of the network.
    """
    print(f"\n--- Exporting fixed IP assignments for network {network_id} to CSV ---")
    result_rows = []
    try:
        vlans = dashboard.appliance.getNetworkApplianceVlans(network_id)
        if not vlans:
            print(f"No VLANs found in network {network_id} to export fixed IP assignments from.")
            return
        
        for vlan in vlans:
            vlan_id = vlan.get("id")
            fixed_ips = vlan.get("fixedIpAssignments", {})
            if fixed_ips:
                for mac_address, assignment in fixed_ips.items():
                    row = {
                        "vlan_id": vlan_id,
                        "mac_address": mac_address,
                        "ip": assignment.get("ip", ""),
                        "name": assignment.get("name", "")
                    }
                    result_rows.append(row)
            else:
                print(f"  No fixed IP assignments found for VLAN {vlan_id}.")
        
        if result_rows:
            print("\n--- Fixed IP Assignments (Console Output) ---")
            print("vlan_id,mac_address,ip,name")
            for row in result_rows:
                print(f"{row['vlan_id']},{row['mac_address']},{row['ip']},{row['name']}")
            
            filename = f"{network_id}.csv"
            with open(filename, "w", newline='') as csvfile:
                writer = csv.DictWriter(csvfile, fieldnames=["vlan_id", "mac_address", "ip", "name"])
                writer.writeheader()
                writer.writerows(result_rows)

            print(f"\nCSV file '{filename}' has been created with {len(result_rows)} entries.")
        else:
            print("No fixed IP assignments found across all VLANs to export.")
    except meraki.APIError as e:
        print(f"Meraki API Error exporting fixed IP assignments for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device and VLANs are configured.")
    except Exception as e:
        print(f"An unexpected error occurred while exporting fixed IP assignments for network {network_id}: {e}")

# --- Section 5: Device Live Tools (Applicable to various devices) ---

def get_mac_address_table(serial: str) -> list[dict] | None:
    """
    What it does: Initiates a live MAC table lookup for a given Meraki device serial number
    (e.g., MS switch or MX appliance) and polls the Meraki API until the results are complete.

    Meraki API:
        - Create Device Live Tools MAC Table: https://developer.cisco.com/meraki/api-v1/create-device-live-tools-mac-table/
        - Get Device Live Tools MAC Table: https://developer.cisco.com/meraki/api-v1/get-device-live-tools-mac-table/

    Args:
        serial (str): The serial number of the Meraki device.

    Returns:
        list[dict] | None: A list of dictionaries, where each dictionary represents a MAC table entry.
                           Returns None if the lookup fails, times out, or no entries are found.
    """
    print(f"\n--- Initiating MAC table lookup for device: {serial} ---")
    try:
        create_response = dashboard.devices.createDeviceLiveToolsMacTable(serial)
        
        mac_table_id = create_response.get('macTableId')
        if not mac_table_id:
            print(f"Error: Failed to initiate MAC table lookup for {serial}. No 'macTableId' returned.")
            return None
        
        print(f"MAC table lookup request created. macTableId: {mac_table_id}. Now polling for results...")
        
        max_retries = 20 # Maximum number of times to check for results
        retry_delay_seconds = 5 # How long to wait between checks
        
        for i in range(max_retries):
            print(f"Attempting to retrieve MAC table results (attempt {i+1}/{max_retries})...")
            get_response = dashboard.devices.getDeviceLiveToolsMacTable(serial, mac_table_id)
            
            status = get_response.get('status')
            
            if status == 'complete':
                entries = get_response.get('entries', [])
                print(f"MAC table lookup complete for {serial}. Found {len(entries)} entries.")
                for entry in entries:
                    print(f"  MAC: {entry.get('mac')}, VLAN: {entry.get('vlanId')}, Last Seen: {entry.get('lastAppearedAt')}")
                return entries
            elif status == 'running':
                time.sleep(retry_delay_seconds)
            else:
                print(f"MAC table lookup for {serial} ended with status '{status}'.")
                return None
                
        print(f"Timeout: MAC table lookup for {serial} did not complete within {max_retries * retry_delay_seconds} seconds.")
        return None

    except meraki.APIError as e:
        print(f"Meraki API Error for device {serial} during MAC table lookup: {e}")
        print(f"  Hint: Ensure the device serial is correct and the device is online.")
        return None
    except Exception as e:
        print(f"An unexpected error occurred for device {serial} during MAC table lookup: {e}")
        return None

def get_device_arp_table(serial: str) -> list | None:
    """
    What it does: Retrieves the ARP table for a given Meraki device serial number.
    This function is a placeholder and needs implementation using the appropriate
    Meraki API endpoint for ARP table lookup if available.

    Meraki API: Check the latest Meraki API documentation for device-specific live tools.
                As of a certain version, there might not be a direct 'getDeviceArpTable'
                endpoint similar to 'getDeviceLiveToolsMacTable'. You might need to
                look for client details or other methods to infer ARP information.

    Args:
        serial (str): The serial number of the Meraki device.

    Returns:
        list | None: A list of dictionaries, where each dictionary represents an ARP table entry,
                     or None if the lookup fails or is not implemented.
    """
    print(f"\n--- ARP table lookup for device {serial} ---")
    print("This function is currently a placeholder and needs implementation.")
    print("Direct ARP table lookup via API might not be available for all device types or API versions.")
    print("Consider alternative methods like listing clients and their IP/MAC associations.")
    return None


# --- Main Execution Block (Example Usage) ---
if __name__ == "__main__":
    print("--- Meraki API Python Example Script ---")
    print("\n********************************************************************************")
    print("IMPORTANT NOTE:")
    print("This script contains examples that can MODIFY YOUR MERAKI NETWORK CONFIGURATION.")
    print("ALWAYS test in a lab or non-production environment first.")
    print("********************************************************************************\n")
    print("Remember to clean up any changes made in your test environment!")
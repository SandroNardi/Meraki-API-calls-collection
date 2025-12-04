# type: ignore
import os
import meraki
import time
import json # Used for json.dumps in print statements

# --- 0. Introduction and Setup Guide ---
#
# Welcome to this Meraki API Python example script focusing on MX (Security Appliance) configurations!
#
# This script demonstrates how to manage various settings on a Cisco Meraki MX device
# using the official Meraki Python SDK. It's designed to be a learning resource
# for beginners in Python and the Meraki API, specifically for MX-related tasks.
#
# What this script does:
# - Retrieves and updates global VLAN settings (enable/disable).
# - Retrieves, creates, updates, and deletes individual VLANs.
# - Manages Content Filtering settings (blocked categories, allowed/blocked URL patterns).
# - Configures Intrusion Detection System (IDS) / Intrusion Prevention System (IPS) settings.
# - Manages Layer 3 (L3) and Layer 7 (L7) Firewall Rules.
# - Provides functions to copy all these MX settings from one network to another.
# - Includes a function to reset (clear/disable) these MX settings on a network.
#
# Prerequisites:
# 1. Python 3.7+ installed.
# 2. Meraki Dashboard API Key: You can generate this from your Meraki Dashboard
#    (Organization > Settings > API Access). Keep it secure!
# 3. Meraki Python SDK installed: `pip install meraki`
# 4. At least one active Meraki organization and two networks with MX devices
#    to serve as source and destination for copying/resetting configurations.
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
# The `type: ignore` at the top is a comment for static type checkers (like mypy)
# to ignore potential type issues, which is common in example scripts.

# --- Global Configuration ---
# Replace these placeholder values with your actual Meraki Network IDs.
# You can find these IDs in the Meraki Dashboard URL (e.g., dashboard.meraki.com/o/.../n/YOUR_NETWORK_ID/...).

API_KEY = os.getenv('MK_CSM_KEY')  # Meraki API Key, loaded from environment variable
if not API_KEY:
    print("CRITICAL ERROR: Meraki API Key (MK_CSM_KEY) not found in environment variables.")
    print("Please set the 'MK_CSM_KEY' environment variable before running the script.")
    exit() # Exit if API key is not set, as the script cannot function without it.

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

# --- Meraki API Interaction Functions ---

def get_network_appliance_vlans_settings(network_id: str) -> dict | None:
    """
    What it does: Retrieves the global VLANs settings (whether VLANs are enabled or disabled)
    for a specified Meraki network appliance (MX device).

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-vlans-settings/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        dict | None: A dictionary containing the VLANs settings, or None if an error occurs.
                     Example: {'vlansEnabled': True}
    """
    print(f"\n--- Retrieving global VLANs settings for network {network_id} ---")
    try:
        settings = dashboard.appliance.getNetworkApplianceVlansSettings(network_id)
        print(f"Successfully retrieved VLANs settings for network {network_id}: {settings}")
        return settings
    except meraki.APIError as e:
        print(f"Meraki API Error retrieving VLANs settings for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device.")
        return None
    except Exception as e:
        print(f"An unexpected error occurred while retrieving VLANs settings for network {network_id}: {e}")
        return None

def update_network_appliance_vlans_settings(network_id: str, vlans_enabled: bool) -> None:
    """
    What it does: Updates the global VLANs settings (enable/disable) for a specified Meraki network appliance.

    Meraki API: https://developer.cisco.com/meraki/api-v1/update-network-appliance-vlans-settings/

    Args:
        network_id (str): The ID of the Meraki network.
        vlans_enabled (bool): Whether VLANs should be enabled (True) or disabled (False).
    """
    print(f"\n--- Attempting to set global VLANs enabled status to {vlans_enabled} for network {network_id} ---")
    try:
        dashboard.appliance.updateNetworkApplianceVlansSettings(network_id, vlansEnabled=vlans_enabled)
        print(f"Successfully set VLANs enabled status to {vlans_enabled} for network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error updating VLANs settings for network {network_id}: {e}")
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device.")
        raise # Re-raise the exception for further handling if needed
    except Exception as e:
        print(f"An unexpected error occurred while updating VLANs settings for network {network_id}: {e}")
        raise

def get_network_appliance_vlans(network_id: str) -> list[dict] | None:
    """
    What it does: Retrieves all individual VLANs configured for a specified Meraki network appliance.

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-vlans/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        list[dict] | None: A list of dictionaries, where each dictionary represents a VLAN,
                           or None if an error occurs during retrieval.
    """
    print(f"\n--- Retrieving individual VLANs for network {network_id} ---")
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
        print(f"  Hint: Ensure this network contains a Meraki MX (appliance) device and VLANs are enabled globally.")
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
        vlan_id (str): The ID of the VLAN to delete (as a string).
    """
    print(f"\n--- Attempting to delete VLAN {vlan_id} from network {network_id} ---")
    try:
        dashboard.appliance.deleteNetworkApplianceVlan(network_id, vlan_id)
        print(f"Successfully deleted VLAN {vlan_id} from network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error deleting VLAN {vlan_id} from network {network_id}: {e}")
        print(f"  Hint: VLAN might not exist, or it's currently in use (e.g., by a static route, DHCP scope).")
        # Continue even if one deletion fails, to attempt deleting others in a loop
    except Exception as e:
        print(f"An unexpected error occurred while deleting VLAN {vlan_id} from network {network_id}: {e}")

def create_network_appliance_vlan(network_id: str, vlan_config: dict) -> None:
    """
    What it does: Creates a new VLAN on a Meraki network appliance using the provided configuration.

    Meraki API: https://developer.cisco.com/meraki/api-v1/create-network-appliance-vlan/

    Args:
        network_id (str): The ID of the Meraki network.
        vlan_config (dict): A dictionary containing the VLAN configuration.
                            Must include 'id' (the VLAN ID as a string), 'name', 'subnet', and 'applianceIp'.
                            Example:
                            {
                                "id": "100",
                                "name": "New_VLAN_100",
                                "subnet": "10.0.100.0/24",
                                "applianceIp": "10.0.100.1"
                            }
    """
    vlan_id = vlan_config.get('id')
    vlan_name = vlan_config.get('name', 'N/A')
    if vlan_id is None:
        print(f"Error: VLAN configuration missing 'id'. Cannot create VLAN '{vlan_name}'.")
        return

    print(f"\n--- Attempting to create VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id} ---")
    
    # Required parameters for createNetworkApplianceVlan
    required_payload_params = ['name', 'subnet', 'applianceIp'] # 'id' is passed as a positional argument
    if not all(key in vlan_config for key in required_payload_params):
        print(f"Error: Missing required parameters ({', '.join(required_payload_params)}) for VLAN creation for VLAN ID {vlan_id}. Skipping.")
        return

    # Filter out read-only parameters or parameters not allowed in create API call.
    # 'id' is passed as a separate positional argument, not in the payload.
    params_to_create = {
        k: v for k, v in vlan_config.items()
        if k not in ['id', 'networkId', 'url', 'groupPolicyId', 'templateVlanType']
    }
    
    try:
        # Note: The 'id' is passed as a separate argument to the create function in the SDK.
        dashboard.appliance.createNetworkApplianceVlan(network_id, str(vlan_id), **params_to_create)
        print(f"Successfully created VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error creating VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id}: {e}")
        print(f"  Hint: Check if the VLAN ID is already in use, or if the subnet/appliance IP conflicts with existing configurations.")
    except Exception as e:
        print(f"An unexpected error occurred while creating VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id}: {e}")

def update_network_appliance_vlan(network_id: str, vlan_config: dict) -> None:
    """
    What it does: Updates an existing VLAN on a Meraki network appliance using the provided configuration.

    Meraki API: https://developer.cisco.com/meraki/api-v1/update-network-appliance-vlan/

    Args:
        network_id (str): The ID of the Meraki network.
        vlan_config (dict): A dictionary containing the VLAN configuration.
                            Must include 'id' (the VLAN ID as a string).
                            Example:
                            {
                                "id": "100",
                                "name": "Updated_VLAN_100",
                                "subnet": "10.0.100.0/24",
                                "applianceIp": "10.0.100.1"
                            }
    """
    vlan_id = vlan_config.get('id')
    vlan_name = vlan_config.get('name', 'N/A')
    if vlan_id is None:
        print(f"Error: VLAN configuration missing 'id'. Cannot update VLAN '{vlan_name}'.")
        return

    print(f"\n--- Attempting to update VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id} ---")
    
    # Filter out read-only parameters or parameters not allowed in update API call.
    # 'id' is passed as a separate positional argument, not in the payload.
    params_to_update = {
        k: v for k, v in vlan_config.items()
        if k not in ['id', 'networkId', 'url', 'groupPolicyId', 'templateVlanType']
    }
    
    try:
        # Note: The 'id' is passed as a separate argument to the update function in the SDK.
        dashboard.appliance.updateNetworkApplianceVlan(network_id, str(vlan_id), **params_to_update)
        print(f"Successfully updated VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id}.")
    except meraki.APIError as e:
        print(f"Meraki API Error updating VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id}: {e}")
        print(f"  Hint: Check if the VLAN ID exists. Ensure the update payload is valid for the API.")
    except Exception as e:
        print(f"An unexpected error occurred while updating VLAN '{vlan_name}' (ID: {vlan_id}) on network {network_id}: {e}")


def clone_vlans_between_networks(source_network_id: str, destination_network_id: str):
    """
    What it does: Clones VLAN configurations from a source Meraki network to a destination Meraki network.
    This function handles the complexities of Meraki's VLAN API, including the constraint that
    a network must always have at least one VLAN enabled if VLANs are enabled.

    The process involves:
    1. Ensuring VLANs are enabled on the destination network.
    2. Retrieving all VLANs from the source network.
    3. Retrieving current VLANs from the destination network.
    4. Identifying which VLANs need to be created, updated, or deleted on the destination.
    5. Executing creations and updates first.
    6. Executing deletions, carefully managing the "at least one VLAN" constraint to avoid errors.

    Args:
        source_network_id (str): The ID of the source network.
        destination_network_id (str): The ID of the destination network.
    """
    print(f"\n--- Initiating VLAN cloning from {source_network_id} to {destination_network_id} ---")
    print("WARNING: This operation will MODIFY VLANs on the DESTINATION network. Proceed with caution!")

    # 1. Ensure VLANs are enabled on the destination network
    try:
        dest_vlans_settings = get_network_appliance_vlans_settings(destination_network_id)
        if dest_vlans_settings and not dest_vlans_settings.get('vlansEnabled'):
            print(f"VLANs are currently disabled on destination network {destination_network_id}. Enabling them.")
            update_network_appliance_vlans_settings(destination_network_id, True)
            time.sleep(2) # Give Meraki a moment to apply the change
        elif not dest_vlans_settings: # If unable to retrieve settings, attempt to enable defensively
            print(f"Could not retrieve VLANs settings for destination network {destination_network_id}. Attempting to enable anyway.")
            update_network_appliance_vlans_settings(destination_network_id, True)
            time.sleep(2)
        else:
            print(f"VLANs are already enabled on destination network {destination_network_id}.")
    except Exception as e:
        print(f"Error ensuring VLANs are enabled on destination network {destination_network_id}: {e}. Aborting VLAN clone.")
        return

    # 2. Get VLANs from the source network
    source_vlans = get_network_appliance_vlans(source_network_id)
    if not source_vlans:
        print(f"No VLANs found in source network {source_network_id} or an error occurred. Aborting VLAN clone.")
        return

    # 3. Get current destination VLANs to compare
    destination_vlans_before_changes = get_network_appliance_vlans(destination_network_id)
    destination_vlan_ids_before = {vlan['id'] for vlan in destination_vlans_before_changes} if destination_vlans_before_changes else set()
    source_vlan_ids = {vlan['id'] for vlan in source_vlans}

    vlan_configs_to_create = []
    vlan_configs_to_update = []
    vlan_ids_to_delete = []

    # 4. Identify creations and updates
    for source_vlan in source_vlans:
        if source_vlan['id'] in destination_vlan_ids_before:
            # If VLAN exists in destination, it's an update
            vlan_configs_to_update.append(source_vlan)
        else:
            # If VLAN does not exist in destination, it's a creation
            vlan_configs_to_create.append(source_vlan)

    # Identify deletions
    for dest_vlan in destination_vlans_before_changes:
        if dest_vlan['id'] not in source_vlan_ids:
            # If VLAN exists in destination but not in source, it's a deletion
            vlan_ids_to_delete.append(dest_vlan['id'])

    # Sort VLANs for creation (ascending ID) and deletion (descending ID)
    # Sorting by ID can sometimes help with dependencies, though not strictly required by Meraki API.
    vlan_configs_to_create_sorted = sorted(vlan_configs_to_create, key=lambda x: int(x['id']))
    vlan_configs_to_update_sorted = sorted(vlan_configs_to_update, key=lambda x: int(x['id']))
    vlan_ids_to_delete_sorted = sorted(vlan_ids_to_delete, key=int, reverse=True) # Delete higher IDs first

    # 5. Execute creations first
    if vlan_configs_to_create_sorted:
        print(f"Creating {len(vlan_configs_to_create_sorted)} new VLANs on destination network {destination_network_id}...")
        for vlan_config in vlan_configs_to_create_sorted:
            create_network_appliance_vlan(destination_network_id, vlan_config)
            time.sleep(0.5) # Small delay to avoid hitting API limits too quickly
    else:
        print("No new VLANs to create on the destination network.")

    # Execute updates
    if vlan_configs_to_update_sorted:
        print(f"Updating {len(vlan_configs_to_update_sorted)} existing VLANs on destination network {destination_network_id}...")
        for vlan_config in vlan_configs_to_update_sorted:
            update_network_appliance_vlan(destination_network_id, vlan_config)
            time.sleep(0.5) # Small delay
    else:
        print("No existing VLANs to update on the destination network.")

    # 6. Execute deletions, being careful about the last VLAN
    if vlan_ids_to_delete_sorted:
        print(f"Deleting {len(vlan_ids_to_delete_sorted)} VLANs from destination network {destination_network_id}...")
        for vlan_id_to_delete in vlan_ids_to_delete_sorted:
            # Re-check current destination VLANs count before each deletion
            current_dest_vlans = get_network_appliance_vlans(destination_network_id)
            if current_dest_vlans and len(current_dest_vlans) > 1:
                delete_network_appliance_vlan(destination_network_id, str(vlan_id_to_delete))
            else:
                print(f"Skipping deletion of VLAN {vlan_id_to_delete} from network {destination_network_id} as it would leave zero VLANs. "
                      "Meraki requires at least one VLAN to be present if VLANs are enabled.")
            time.sleep(0.5) # Small delay
    else:
        print("No VLANs to delete from the destination network.")

    print(f"\n--- Finished VLAN cloning to {destination_network_id} ---")


def list_content_filtering_settings(network_id: str) -> dict | None:
    """
    What it does: Retrieves the current content filtering settings (blocked URL categories and patterns)
    for a specified Meraki network appliance (MX device).

    Meraki API: https://developer.cisco.com/meraki/api-v1/get-network-appliance-content-filtering/

    Args:
        network_id (str): The ID of the Meraki network.

    Returns:
        dict | None: A dictionary containing the current content filtering settings
                     ('blockedUrlCategories' as list of strings (IDs), 'allowedUrlPatterns', 'blockedUrlPatterns'),
                     or None if an error occurs during retrieval.
    """
    print(f"\n--- Retrieving content filtering settings for network {network_id} ---")
    try:
        current_config = dashboard.appliance.getNetworkApplianceContentFiltering(network_id)
        
        # The API returns blockedUrlCategories as a list of dictionaries (e.g., [{'id': '1', 'name': 'Adult content'}]).
        # For setting/updating, it often expects just the list of IDs (strings).
        blocked_categories_ids = [
            cat.get('id') for cat in current_config.get('blockedUrlCategories', []) if cat and cat.get('id')
        ]

        settings = {
            'blockedUrlCategories': blocked_categories_ids, # Extract only IDs for consistency with update payload
            'allowedUrlPatterns': current_config.get('allowedUrlPatterns', []),
            'blockedUrlPatterns': current_config.get('blockedUrlPatterns', [])
        }
        print(f"Successfully retrieved content filtering settings for network {network_id}.")
        print(f"  Blocked Categories (IDs): {settings['blockedUrlCategories']}")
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
        - Update Network Appliance Content Filtering: https://developer.cisco.com/meraki/api-v1/update-network-appliance-content-filtering/

    Args:
        network_id (str): The ID of the Meraki network.
        blocked_categories (list[str], optional): List of blocked URL category IDs to set.
                                             If None, existing blocked categories remain unchanged.
                                             If an empty list `[]`, existing blocked categories will be cleared.
                                             Example: ['1', '2']
        allowed_patterns (list[str], optional): List of allowed URL patterns to set.
                                           If None, existing allowed patterns remain unchanged.
                                           If an empty list `[]`, existing allowed patterns will be cleared.
                                           Example: ['*google.com/*', 'cisco.com']
        blocked_patterns (list[str], optional): List of blocked URL patterns to set.
                                           If None, existing blocked patterns remain unchanged.
                                           If an empty list `[]`, existing blocked patterns will be cleared.
                                           Example: ['*facebook.com/*', 'youtube.com']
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
            print(f"  Rule {i+1}: Policy='{rule.get('policy')}', Protocol='{rule.get('protocol')}', Source='{rule.get('srcCidr')}:{rule.get('srcPort')}', Destination='{rule.get('destCidr')}:{rule.get('destPort')}'")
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
            print(f"  Rule {i+1}: Policy='{rule.get('policy')}', Type='{rule.get('type')}', Value='{rule.get('value')}'")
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

# --- Main Copy/Reset Functions ---

def copy_mx_settings_between_networks(source_network_id: str, destination_network_id: str):
    """
    What it does: Copies L3 firewall rules, L7 firewall rules, content filtering settings,
    IDS settings, and VLAN configurations from a source Meraki network to a destination Meraki network.
    This is a high-level function that orchestrates calls to the individual setting functions.

    Args:
        source_network_id (str): The ID of the source network.
        destination_network_id (str): The ID of the destination network.
    """
    print(f"\n--- Initiating full MX Settings Copy from {source_network_id} to {destination_network_id} ---")
    print("WARNING: This operation will OVERWRITE configurations on the DESTINATION network. Proceed with caution!")

    # 0. Clone VLANs (performed first due to potential dependencies for other settings)
    print("\n--- Starting VLAN Cloning ---")
    clone_vlans_between_networks(source_network_id, destination_network_id)
    print("--- VLAN Cloning Complete ---\n")

    # 1. Copy L3 Firewall Rules
    print("Attempting to copy L3 Firewall Rules...")
    source_l3_rules_config = get_l3_firewall_rules(source_network_id)
    if source_l3_rules_config:
        l3_rules = source_l3_rules_config.get('rules', [])
        syslog_default_rule = source_l3_rules_config.get('syslogDefaultRule')
        try:
            update_l3_firewall_rules(destination_network_id, l3_rules, syslog_default_rule)
            print(f"Successfully copied {len(l3_rules)} L3 firewall rules to {destination_network_id}.")
        except Exception as e:
            print(f"Failed to copy L3 firewall rules: {e}")
    else:
        print(f"Could not retrieve L3 firewall rules from source network {source_network_id}. Skipping.")

    # 2. Copy L7 Firewall Rules
    print("\nAttempting to copy L7 Firewall Rules...")
    source_l7_rules_config = get_l7_firewall_rules(source_network_id)
    if source_l7_rules_config:
        l7_rules = source_l7_rules_config.get('rules', [])
        try:
            update_l7_firewall_rules(destination_network_id, l7_rules)
            print(f"Successfully copied {len(l7_rules)} L7 firewall rules to {destination_network_id}.")
        except Exception as e:
            print(f"Failed to copy L7 firewall rules: {e}")
    else:
        print(f"Could not retrieve L7 firewall rules from source network {source_network_id}. Skipping.")

    # 3. Copy Content Filtering Settings
    print("\nAttempting to copy Content Filtering Settings...")
    source_cf_settings = list_content_filtering_settings(source_network_id)
    if source_cf_settings:
        blocked_categories_to_copy = source_cf_settings.get('blockedUrlCategories')
        allowed_patterns_to_copy = source_cf_settings.get('allowedUrlPatterns')
        blocked_patterns_to_copy = source_cf_settings.get('blockedUrlPatterns')

        # print(f"  Content Filtering settings to copy (blocked categories): {blocked_categories_to_copy}") # Uncomment for detailed debug
        # print(f"  Content Filtering settings to copy (allowed patterns): {allowed_patterns_to_copy}") # Uncomment for detailed debug
        # print(f"  Content Filtering settings to copy (blocked patterns): {blocked_patterns_to_copy}") # Uncomment for detailed debug

        try:
            overwrite_content_filtering_settings(
                destination_network_id,
                blocked_categories=blocked_categories_to_copy,
                allowed_patterns=allowed_patterns_to_copy,
                blocked_patterns=blocked_patterns_to_copy
            )
            print(f"Successfully copied content filtering settings to {destination_network_id}.")
        except Exception as e:
            print(f"Failed to copy content filtering settings: {e}")
    else:
        print(f"Could not retrieve content filtering settings from source network {source_network_id}. Skipping.")

    # 4. Copy IDS Settings
    print("\nAttempting to copy IDS Settings...")
    source_ids_settings = get_ids_settings(source_network_id)
    if source_ids_settings:
        ids_mode = source_ids_settings.get('mode')
        ids_ruleset = source_ids_settings.get('idsRulesets')
        if ids_mode:
            try:
                update_network_appliance_ids_ips_settings(
                    destination_network_id,
                    mode=ids_mode,
                    ids_ruleset=ids_ruleset
                )
                print(f"Successfully copied IDS settings (mode: {ids_mode}, ruleset: {ids_ruleset}) to {destination_network_id}.")
            except Exception as e:
                print(f"Failed to copy IDS settings: {e}")
        else:
            print(f"IDS mode not found in source network {source_network_id} settings. Skipping.")
    else:
        print(f"Could not retrieve IDS settings from source network {source_network_id}. Skipping.")

    print(f"\n--- Finished full MX Settings Copy to {destination_network_id} ---")


if __name__ == "__main__":
    print("\n********************************************************************************")
    print("IMPORTANT NOTE:")
    print("This script contains examples that can MODIFY YOUR MERAKI NETWORK CONFIGURATION.")
    print("ALWAYS test in a lab or non-production environment first.")
    print("********************************************************************************\n")

    print("--- Meraki API Python MX Configuration Example Script ---")
    print("This section demonstrates how to call the functions defined above.")
    print("Uncomment the sections you wish to run. Remember to replace placeholder IDs!")
    print("------------------------------------------------------------------\n")

    # --- Configuration for Example Usage ---
    # Replace these with your actual Meraki Network IDs.
    # You can find these in the Meraki Dashboard URL: dashboard.meraki.com/o/.../n/YOUR_NETWORK_ID/...
    # Ensure both networks have an MX (security appliance) device.
    SOURCE_NETWORK_ID = 'YOUR_SOURCE_NETWORK_ID'  # e.g., "L_1234567890123456789"
    DESTINATION_NETWORK_ID = 'YOUR_DESTINATION_NETWORK_ID' # e.g., "L_9876543210987654321"

    if not API_KEY:
        print("Error: Meraki API key (MK_CSM_KEY) not found. Exiting.")
        exit()
    else:
        print(f"Using Meraki API Key: {'*' * (len(API_KEY) - 4) + API_KEY[-4:]}")

    #copy_mx_settings_between_networks(SOURCE_NETWORK_ID,DESTINATION_NETWORK_ID)
    print("Remember to clean up any changes made in your test environment!")
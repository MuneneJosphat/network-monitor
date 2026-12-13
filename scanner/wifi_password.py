import subprocess
import re

def get_saved_password(ssid):
    """
    Reads the saved wifi password for a given network name from this
    machine's own saved network profiles. Only works for networks this
    machine has connected to and saved before. Requires no elevated
    privileges beyond what a normal user already has on their own
    machine's wifi settings.
    """
    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "profile", f"name={ssid}", "key=clear"],
            capture_output=True
        )
        output = result.stdout.decode("utf-8", errors="ignore")

        match = re.search(r"Key Content\s*:\s*(.+)", output)
        if match:
            return match.group(1).strip()
        return None
    except Exception:
        return None

if __name__ == "__main__":
    from wifi_info import get_wifi_details
    details = get_wifi_details()
    ssid = details.get("ssid")

    if not ssid:
        print("Not currently connected to a wifi network.")
    else:
        print(f"Current network: {ssid}")
        password = get_saved_password(ssid)
        if password:
            print(f"Saved password: {password}")
        else:
            print("No saved password found for this network (common on enterprise networks like eduroam, which don't use a simple password).")
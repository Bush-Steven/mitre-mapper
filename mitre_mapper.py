import sys

MITRE_MAP = {
    "powershell": ("T1059", "Command and Scripting Interpreter"),
    "cmd execution": ("T1059", "Command and Scripting Interpreter"),
    "suspicious script": ("T1059", "Command and Scripting Interpreter"),
    
    "phishing email": ("T1566", "Phishing"),
    "malicious attachment": ("T1204", "User Execution"),
    
    "credential dumping": ("T1003", "OS Credential Dumping"),
    "lsass dump": ("T1003", "OS Credential Dumping"),
    
    "brute force": ("T1110", "Brute Force"),
    
    "lateral movement": ("T1021", "Remote Services"),
    
    "suspicious network traffic": ("T1071", "Application Layer Protocol"),
}

def map_alert(alert):
    alert_lower = alert.lower()

    for key, value in MITRE_MAP.items():
        if key in alert_lower:
            return value

    return ("UNKNOWN", "No matching MITRE technique found")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python mitre_mapper.py '<alert text>'")
        sys.exit(1)

    alert = " ".join(sys.argv[1:])

    technique, name = map_alert(alert)

    print("\nAlert:", alert)
    print("Mapped Technique:", technique, "-", name)

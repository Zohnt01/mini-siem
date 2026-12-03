"""MITRE ATT&CK techniques and Cyber Kill Chain phases used by the rules."""

TECHNIQUES = {
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "Reconnaissance"),
}

# Lockheed Martin Cyber Kill Chain, in order
KILL_CHAIN = [
    "Reconnaissance",
    "Weaponization",
    "Delivery",
    "Exploitation",
    "Installation",
    "Command and Control",
    "Actions on Objectives",
]


def technique_name(tid: str) -> str:
    return TECHNIQUES.get(tid, (tid, ""))[0]


def tactic(tid: str) -> str:
    return TECHNIQUES.get(tid, ("", "Unknown"))[1]


def kill_chain_order(stage: str) -> int:
    return KILL_CHAIN.index(stage) if stage in KILL_CHAIN else len(KILL_CHAIN)

"""Map vulnerability weakness types (CWE) to likely MITRE ATT&CK techniques for attack path analysis.

This is a curated starter mapping, not an exhaustive one. Techniques describe how an attacker would most
likely use the weakness, so analysts can reason about attack paths and not just scores.
"""
CWE_TO_ATTACK = {
    "CWE-78": [("T1190", "Exploit Public-Facing Application"), ("T1059", "Command and Scripting Interpreter")],
    "CWE-77": [("T1190", "Exploit Public-Facing Application"), ("T1059", "Command and Scripting Interpreter")],
    "CWE-917": [("T1190", "Exploit Public-Facing Application"), ("T1059", "Command and Scripting Interpreter")],
    "CWE-502": [("T1190", "Exploit Public-Facing Application"), ("T1203", "Exploitation for Client Execution")],
    "CWE-416": [("T1210", "Exploitation of Remote Services")],
    "CWE-20": [("T1210", "Exploitation of Remote Services")],
    "CWE-269": [("T1068", "Exploitation for Privilege Escalation")],
    "CWE-330": [("T1210", "Exploitation of Remote Services"), ("T1078", "Valid Accounts")],
    "CWE-125": [("T1040", "Network Sniffing"), ("T1552", "Unsecured Credentials")],
    "CWE-119": [("T1190", "Exploit Public-Facing Application"), ("T1539", "Steal Web Session Cookie")],
    "CWE-200": [("T1040", "Network Sniffing")],
    "CWE-22": [("T1190", "Exploit Public-Facing Application"), ("T1005", "Data from Local System")],
    "CWE-364": [("T1210", "Exploitation of Remote Services")],
    "CWE-354": [("T1557", "Adversary-in-the-Middle")],
    "CWE-835": [("T1499", "Endpoint Denial of Service")],
}


def techniques_for(cwe: str | None) -> list[tuple[str, str]]:
    if not cwe:
        return []
    return CWE_TO_ATTACK.get(cwe.strip().upper(), [])


def format_techniques(cwe: str | None) -> str:
    return "; ".join(f"{tid} {name}" for tid, name in techniques_for(cwe))

"""Project-wide constants.

The ATT&CK release is PINNED deliberately: master moves with every MITRE
release, which would silently change all downstream counts. Bump ATTACK_VERSION
here (and re-run the fetch + verification) when you intentionally upgrade.
"""

# --- MITRE ATT&CK source (Task 1.1) ---
ATTACK_VERSION: str = "19.2"
ATTACK_DOMAIN: str = "enterprise-attack"
ATTACK_REPO: str = "mitre-attack/attack-stix-data"

ATTACK_BUNDLE_FILENAME: str = f"{ATTACK_DOMAIN}-{ATTACK_VERSION}.json"
ATTACK_BUNDLE_URL: str = (
    f"https://raw.githubusercontent.com/{ATTACK_REPO}/master/"
    f"{ATTACK_DOMAIN}/{ATTACK_BUNDLE_FILENAME}"
)

# The STIX source_name that carries ATT&CK external IDs (T####, TA####, M####, S####).
ATTACK_EXTERNAL_SOURCE: str = "mitre-attack"

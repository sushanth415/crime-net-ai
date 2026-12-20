"""Crime classification, legal reference mapping, station routing, and officer selection."""

import math
import sqlite3
from typing import Any

CRIME_KEYWORDS: dict[str, tuple[str, ...]] = {
    "Theft": ("theft", "stole", "stolen", "robbery", "robbed", "burglary", "snatching", "shoplifting"),
    "Fraud": ("fraud", "scam", "cheating", "forgery", "forged", "counterfeit"),
    "Cybercrime": ("hacking", "hacked", "phishing", "cyber", "malware", "data breach", "ransomware"),
    "Assault": ("assault", "attacked", "injured", "beaten", "stabbed"),
    "Drug-related": ("drug", "narcotics", "smuggling", "trafficking", "contraband"),
    "Extortion": ("extortion", "ransom", "blackmail", "threatened"),
    "Homicide": ("murder", "killed", "homicide"),
    "Kidnapping": ("kidnap", "abduct"),
    "Financial crime": ("money laundering", "bribery", "corruption", "embezzlement", "bribe"),
    "Arson/Vandalism": ("arson", "vandalism", "damaged property", "set fire"),
}

PRIORITY_MAP: dict[str, str] = {
    "Homicide": "High",
    "Kidnapping": "High",
    "Extortion": "High",
    "Drug-related": "High",
    "Assault": "Medium",
    "Cybercrime": "Medium",
    "Financial crime": "Medium",
    "Arson/Vandalism": "Medium",
    "Theft": "Low",
    "Fraud": "Low",
}

LEGAL_REFERENCE: dict[str, dict[str, Any]] = {
    "Theft": {
        "law": "Bharatiya Nyaya Sanhita (BNS), 2023",
        "items": [
            "Section 303 — Theft",
            "Section 305 — Theft in a dwelling house / of a vehicle or its parts (if applicable)",
        ],
    },
    "Fraud": {
        "law": "Bharatiya Nyaya Sanhita (BNS), 2023",
        "items": [
            "Section 318 — Cheating",
            "Section 319 — Cheating by personation",
            "Section 316 — Criminal breach of trust (if entrusted funds/property were misused)",
        ],
    },
    "Cybercrime": {
        "law": "Information Technology Act, 2000",
        "items": [
            "Section 66 — Computer-related offences",
            "Section 66C — Identity theft",
            "Section 66D — Cheating by personation using a computer resource",
        ],
    },
    "Assault": {
        "law": "Bharatiya Nyaya Sanhita (BNS), 2023",
        "items": [
            "Section 115 — Voluntarily causing hurt",
            "Section 118 — Hurt by dangerous weapons or means (if applicable)",
        ],
    },
    "Drug-related": {
        "law": "Narcotic Drugs and Psychotropic Substances (NDPS) Act, 1985",
        "items": [
            "Applicable section depends on the substance and quantity — refer to the NDPS Act directly"
        ],
    },
    "Extortion": {
        "law": "Bharatiya Nyaya Sanhita (BNS), 2023",
        "items": ["Section 308 — Extortion"],
    },
    "Homicide": {
        "law": "Bharatiya Nyaya Sanhita (BNS), 2023",
        "items": [
            "Section 100/101 — Culpable homicide / Murder — exact charge depends on intent and is for the investigating officer and courts to determine"
        ],
    },
    "Kidnapping": {
        "law": "Bharatiya Nyaya Sanhita (BNS), 2023",
        "items": [
            "Chapter VI (Offences Affecting the Human Body) — kidnapping/abduction provisions — confirm exact section with a legal officer"
        ],
    },
    "Financial crime": {
        "law": "Prevention of Corruption Act, 1988 / Prevention of Money Laundering Act, 2002",
        "items": ["Refer to the relevant special Act — outside the scope of the BNS"],
    },
    "Arson/Vandalism": {
        "law": "Bharatiya Nyaya Sanhita (BNS), 2023",
        "items": [
            "Section 324 — Mischief",
            "Section 326 — Mischief by fire or explosive substance (if applicable)",
        ],
    },
}

GENERIC_STEPS: dict[str, list[str]] = {
    "Theft": [
        "Note down serial numbers, photos, or receipts of the stolen item(s)",
        "Check for CCTV coverage near the location and time of the incident",
        "List anyone who was present or may have witnessed it",
    ],
    "Fraud": [
        "Preserve payment receipts, bank statements, and any written/message communication",
        "Note down account numbers, UPI IDs, or payment references involved",
        "Avoid further contact or payments to the other party until advised",
    ],
    "Cybercrime": [
        "Take screenshots of messages, profiles, or transactions before they can be deleted",
        "Note transaction IDs, wallet addresses, or account handles involved",
        "Do not click further links or make further payments; change relevant passwords",
    ],
    "Assault": [
        "Seek medical attention and keep a copy of the medical examination report",
        "Note the time, place, and any witnesses to the incident",
        "Avoid direct confrontation with the other party",
    ],
    "Drug-related": [
        "Avoid handling any substances directly",
        "Note the location and any vehicles or people involved",
    ],
    "Extortion": [
        "Preserve any messages, calls, or notes making the threat/demand",
        "Avoid making any payment until you've spoken with an investigating officer",
    ],
    "Homicide": [
        "Do not disturb the scene; contact emergency services immediately if not already done"
    ],
    "Kidnapping": [
        "Contact the police immediately — this is time-critical",
        "Share the last known location, contact number, and description of the person",
    ],
    "Financial crime": [
        "Preserve all financial records, invoices, and correspondence related to the matter"
    ],
    "Arson/Vandalism": [
        "Photograph the damage before any cleanup or repair",
        "Note the approximate time and any witnesses",
    ],
}

DEFAULT_STEPS: list[str] = [
    "Describe what happened in as much detail as possible — who, what, when, where",
    "Note down any names, phone numbers, vehicle numbers, or places involved",
    "Preserve any physical or digital evidence you already have before it's lost",
]

KNOWN_LOCATION_COORDS: dict[str, tuple[float, float]] = {
    "mumbai": (19.0760, 72.8777),
    "new delhi": (28.6139, 77.2090),
    "delhi": (28.6139, 77.2090),
    "bengaluru": (12.9716, 77.5946),
    "bangalore": (12.9716, 77.5946),
    "chennai": (13.0827, 80.2707),
    "kolkata": (22.5726, 88.3639),
    "hyderabad": (17.3850, 78.4867),
    "pune": (18.5204, 73.8567),
    "ahmedabad": (23.0225, 72.5714),
    "jaipur": (26.9124, 75.7873),
    "lucknow": (26.8467, 80.9462),
    "kanpur": (26.4499, 80.3319),
    "nagpur": (21.1458, 79.0882),
    "indore": (22.7196, 75.8577),
    "bhopal": (23.2599, 77.4126),
    "patna": (25.5941, 85.1376),
    "surat": (21.1702, 72.8311),
    "vadodara": (22.3072, 73.1812),
    "coimbatore": (11.0168, 76.9558),
    "nashik": (19.9975, 73.7898),
    "amaravati": (16.5062, 80.6480),
    "vijayawada": (16.5062, 80.6480),
    "guntur": (16.3067, 80.4365),
    "visakhapatnam": (17.6868, 83.2185),
    "vizag": (17.6868, 83.2185),
    "gurugram": (28.4595, 77.0266),
    "gurgaon": (28.4595, 77.0266),
    "noida": (28.5355, 77.3910),
    "chandigarh": (30.7333, 76.7794),
    "kochi": (9.9312, 76.2673),
    "thane": (19.2183, 72.9781),
    "rajahmundry": (17.0005, 81.8040),
}

CITY_ALIASES: dict[str, str] = {
    "bangalore": "bengaluru",
    "vizag": "visakhapatnam",
    "new delhi": "delhi",
}

PUBLIC_STAGE: dict[str, str] = {
    "Filed": "Complaint Reviewed",
    "Assigned": "Officer Assigned",
    "Investigating": "Investigation In Progress",
    "Closed": "Case Closed",
}


def detect_crime_types(text: str) -> list[str]:
    """Return matching crime categories based on case narrative keywords."""
    lower = text.lower()
    return [
        crime_type
        for crime_type, keywords in CRIME_KEYWORDS.items()
        if any(kw in lower for kw in keywords)
    ]


def derive_priority(crime_types: list[str]) -> str:
    """Derive case priority (Low, Medium, High) from detected crime types."""
    if not crime_types:
        return "Low"
    levels = {PRIORITY_MAP.get(t, "Low") for t in crime_types}
    if "High" in levels:
        return "High"
    if "Medium" in levels:
        return "Medium"
    return "Low"


def generate_ai_assessment(text: str) -> dict[str, Any]:
    """Generate rule-based crime tags, priority, legal references, and next steps."""
    crime_types = detect_crime_types(text)
    legal = [
        {"type": t, **LEGAL_REFERENCE[t]}
        for t in crime_types
        if t in LEGAL_REFERENCE
    ]
    seen_steps: list[str] = []
    for t in crime_types:
        for step in GENERIC_STEPS.get(t, ()):
            if step not in seen_steps:
                seen_steps.append(step)
    if not seen_steps:
        seen_steps = list(DEFAULT_STEPS)

    return {
        "crime_types": crime_types,
        "primary_type": crime_types[0] if crime_types else "Unclassified",
        "priority": derive_priority(crime_types),
        "legal": legal,
        "steps": seen_steps,
    }


def detect_city_in_text(text: str) -> str | None:
    """Return the first known Indian city mentioned in complaint text, if any."""
    lower = text.lower()
    for city in KNOWN_LOCATION_COORDS:
        if city in lower:
            return city.title()
    return None


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Calculate great-circle distance in kilometers between two coordinates."""
    radius_km = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lon = math.radians(lon2 - lon1)
    a = (
        math.sin(d_lat / 2) ** 2
        + math.cos(math.radians(lat1))
        * math.cos(math.radians(lat2))
        * math.sin(d_lon / 2) ** 2
    )
    return radius_km * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def route_station(
    conn: sqlite3.Connection, city: str | None, text: str
) -> tuple[dict[str, Any], str]:
    """Route a complaint to a seeded police station and return (station_dict, resolved_city)."""
    stations = [
        dict(row)
        for row in conn.execute(
            "SELECT id, name, city, lat, lng FROM stations ORDER BY id ASC"
        ).fetchall()
    ]
    fallback = next((s for s in stations if s["id"] == "ST-GEN-01"), stations[-1])

    raw_city = (city or "").strip()
    if not raw_city or raw_city.lower() == "unspecified":
        detected = detect_city_in_text(text)
        raw_city = detected or ""

    if not raw_city:
        return fallback, "Unspecified"

    key = raw_city.lower()
    canonical = CITY_ALIASES.get(key, key)

    for station in stations:
        if station["city"].lower() == canonical:
            return station, station["city"]

    coords = KNOWN_LOCATION_COORDS.get(key) or KNOWN_LOCATION_COORDS.get(canonical)
    if coords is not None:
        regional = [s for s in stations if s["id"] != "ST-GEN-01"]
        if regional:
            nearest = min(
                regional,
                key=lambda s: haversine_km(coords[0], coords[1], s["lat"], s["lng"]),
            )
            return nearest, raw_city

    return fallback, raw_city


def pick_station_investigator(
    conn: sqlite3.Connection, station_id: str
) -> dict[str, Any] | None:
    """Select an investigator at the routed station with the fewest open cases."""
    row = conn.execute(
        """
        SELECT u.id, u.name, u.username, u.station_id,
               COUNT(c.id) AS open_cases
        FROM users u
        LEFT JOIN complaints c
          ON c.investigator_id = u.id AND c.status != 'Closed'
        WHERE u.role = 'investigator' AND u.station_id = ?
        GROUP BY u.id
        ORDER BY open_cases ASC, u.created_at ASC, u.id ASC
        LIMIT 1
        """,
        (station_id,),
    ).fetchone()
    return dict(row) if row is not None else None

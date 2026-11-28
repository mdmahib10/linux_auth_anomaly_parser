from dataclass import dataclass
from datetime import datetime
from typing import optional

@dataclass
class AuthEvent:
    timestamp: datetime
    host: str
    service: str
    event_type: str
    user: Optional[str]: None 
    src_ip: Optional[str]: None
    command: Optional[str]: None
    raw_line: str = ""

EOF

import re


HEADER_RE = re.compile(r"^(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<service>sshd|sudo)(?:\[\d+\])?:\s+(?P<msg>.+)$")


import os
from pathlib import Path
import time
from dotenv import load_dotenv

SIMULATED_EVENTS = [
    "Dec 20 14:10:01 prod-web-01 sshd[1042]: Failed password for invalid user admin from 185.220.101.42 port 54122 ssh2",
    "Dec 20 14:10:02 prod-web-01 sshd[1043]: Failed password for invalid user root from 185.220.101.42 port 54124 ssh2",
    "Dec 20 14:10:03 prod-web-01 sshd[1044]: Failed password for invalid user ubuntu from 185.220.101.42 port 54128 ssh2",
    "Dec 20 14:10:04 prod-web-01 sshd[1045]: Failed password for invalid user deploy from 185.220.101.42 port 54130 ssh2",
    "Dec 20 14:10:05 prod-web-01 sshd[1046]: Failed password for invalid user postgres from 185.220.101.42 port 54132 ssh2",
    '203.0.113.55 - - [20/Dec/2026:14:10:07 +0530] "GET /login?user=admin\'%20OR%201=1-- HTTP/1.1" 401 512',
    '198.51.100.77 - - [20/Dec/2026:14:10:09 +0530] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 288',
]

def simulate() -> None:
    load_dotenv()
    log_path = Path(os.getenv("LOG_FILE_PATH", "logs/sample_security.log"))
    log_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[Simulator] Injecting {len(SIMULATED_EVENTS)} attack log entries into {log_path}...")
    with open(log_path, "a", encoding="utf-8") as f:
        for event in SIMULATED_EVENTS:
            f.write(event + "\n")
            f.flush()
            print(f"[Simulator] Wrote: {event[:80]}...")
            time.sleep(0.8)
    print("[Simulator] Attack simulation complete. Check AutoSOC logs and reports/ folder.")

if __name__ == "__main__":
    simulate()

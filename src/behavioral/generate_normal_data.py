import random
import pandas as pd
from pathlib import Path

random.seed(42)

N_SESSIONS = 2000

rows = []

for _ in range(N_SESSIONS):

    # Typical USB/device session duration
    duration = max(30, int(random.gauss(900, 300)))

    # Normal file activity
    files_accessed = max(1, int(random.gauss(25, 10)))
    files_created = max(0, int(random.gauss(5, 3)))
    files_modified = max(0, int(random.gauss(3, 2)))
    files_deleted = max(0, int(random.gauss(1, 1)))

    # Normal USB usage rarely involves executable files
    executables_accessed = random.choices(
        [0, 1, 2],
        weights=[0.90, 0.08, 0.02]
    )[0]

    executables_created = random.choices(
        [0, 1],
        weights=[0.98, 0.02]
    )[0]

    executables_executed = random.choices(
        [0, 1],
        weights=[0.995, 0.005]
    )[0]

    execution_count = executables_executed

    # Registry changes are uncommon during normal USB usage
    registry_changes = random.choices(
        [0, 1],
        weights=[0.97, 0.03]
    )[0]

    persistence_events = 0

    # Normal network activity
    network_connections = max(
        0,
        int(random.gauss(2, 1))
    )

    new_external_destinations = random.choices(
        [0, 1],
        weights=[0.95, 0.05]
    )[0]

    # Login failures are usually zero
    failed_logins = random.choices(
        [0, 1, 2],
        weights=[0.96, 0.035, 0.005]
    )[0]

    # Most sessions happen during normal working hours
    odd_hour = random.choices(
        [0, 1],
        weights=[0.95, 0.05]
    )[0]

    # Number of processes observed
    new_processes = random.choices(
        [0, 1, 2],
        weights=[0.90, 0.08, 0.02]
    )[0]

    files_modified_after_execution = 0
    network_after_execution = 0

    rows.append({
        "session_duration_min": duration / 60,
        "files_accessed": files_accessed,
        "files_created": files_created,
        "files_modified": files_modified,
        "files_deleted": files_deleted,
        "executables_accessed": executables_accessed,
        "executables_created": executables_created,
        "executables_executed": executables_executed,
        "execution_count": execution_count,
        "registry_changes": registry_changes,
        "persistence_events": persistence_events,
        "network_connections": network_connections,
        "new_external_destinations": new_external_destinations,
        "failed_logins": failed_logins,
        "odd_hour": odd_hour,
        "new_processes": new_processes,
        "files_modified_after_execution": files_modified_after_execution,
        "network_after_execution": network_after_execution,
    })


df = pd.DataFrame(rows)

output = Path(
    r"C:\Users\Tanmay Dongre\OneDrive\Desktop\Cyber security"
) / "cases" / "training" / "normal_sessions.csv"

output.parent.mkdir(parents=True, exist_ok=True)

df.to_csv(output, index=False)

print(f"Generated {len(df)} normal sessions.")
print(f"Saved to: {output}")
print("\nFeature columns:")
for column in df.columns:
    print(f" - {column}")
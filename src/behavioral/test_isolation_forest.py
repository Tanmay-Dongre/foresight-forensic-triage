import joblib
import pandas as pd
from pathlib import Path

BASE_DIR = Path(
    r"C:\Users\Tanmay Dongre\OneDrive\Desktop\Cyber security"
)

MODEL_PATH = BASE_DIR / "models" / "isolation_forest" / "isolation_forest.joblib"

FEATURES = [
    "session_duration_min",
    "files_accessed",
    "files_created",
    "files_modified",
    "files_deleted",
    "executables_accessed",
    "executables_created",
    "executables_executed",
    "execution_count",
    "registry_changes",
    "persistence_events",
    "network_connections",
    "new_external_destinations",
    "failed_logins",
    "odd_hour",
    "new_processes",
    "files_modified_after_execution",
    "network_after_execution",
]

# --------------------------------------------------
# TEST CASES
# --------------------------------------------------

cases = {

    "NORMAL USB": {
        "session_duration_min": 15,
        "files_accessed": 22,
        "files_created": 5,
        "files_modified": 2,
        "files_deleted": 0,
        "executables_accessed": 0,
        "executables_created": 0,
        "executables_executed": 0,
        "execution_count": 0,
        "registry_changes": 0,
        "persistence_events": 0,
        "network_connections": 1,
        "new_external_destinations": 0,
        "failed_logins": 0,
        "odd_hour": 0,
        "new_processes": 0,
        "files_modified_after_execution": 0,
        "network_after_execution": 0,
    },

    "ODD-HOUR BENIGN USB": {
        "session_duration_min": 12,
        "files_accessed": 18,
        "files_created": 1,
        "files_modified": 0,
        "files_deleted": 0,
        "executables_accessed": 0,
        "executables_created": 0,
        "executables_executed": 0,
        "execution_count": 0,
        "registry_changes": 0,
        "persistence_events": 0,
        "network_connections": 1,
        "new_external_destinations": 0,
        "failed_logins": 0,
        "odd_hour": 1,
        "new_processes": 0,
        "files_modified_after_execution": 0,
        "network_after_execution": 0,
    },

    "SUSPICIOUS USB EXECUTION": {
        "session_duration_min": 15,
        "files_accessed": 40,
        "files_created": 12,
        "files_modified": 8,
        "files_deleted": 2,
        "executables_accessed": 4,
        "executables_created": 3,
        "executables_executed": 2,
        "execution_count": 2,
        "registry_changes": 4,
        "persistence_events": 2,
        "network_connections": 9,
        "new_external_destinations": 5,
        "failed_logins": 2,
        "odd_hour": 1,
        "new_processes": 4,
        "files_modified_after_execution": 6,
        "network_after_execution": 1,
    },
}


model = joblib.load(MODEL_PATH)

df = pd.DataFrame.from_dict(cases, orient="index")

X = df[FEATURES]

predictions = model.predict(X)
scores = model.decision_function(X)

print("=" * 70)
print("ISOLATION FOREST BEHAVIOR TEST")
print("=" * 70)

for name, prediction, score in zip(
    cases.keys(),
    predictions,
    scores
):

    result = "ANOMALOUS" if prediction == -1 else "NORMAL"

    print(f"\n{name}")
    print(f"  Result : {result}")
    print(f"  Score  : {score:.4f}")

print("\n" + "=" * 70)
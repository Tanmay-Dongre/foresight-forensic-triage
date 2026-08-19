import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import IsolationForest


BASE_DIR = Path(
    r"C:\Users\Tanmay Dongre\OneDrive\Desktop\Cyber security"
)

DATA_PATH = BASE_DIR / "cases" / "training" / "normal_sessions.csv"

MODEL_DIR = BASE_DIR / "models" / "isolation_forest"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

MODEL_PATH = MODEL_DIR / "isolation_forest.joblib"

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


df = pd.read_csv(DATA_PATH)

X = df[FEATURES]


model = IsolationForest(
    n_estimators=300,
    contamination=0.02,
    random_state=42,
    n_jobs=-1
)

model.fit(X)


joblib.dump(model, MODEL_PATH)

print("Isolation Forest trained successfully.")
print(f"Training samples : {len(X)}")
print(f"Features         : {len(FEATURES)}")
print(f"Model saved to   : {MODEL_PATH}")
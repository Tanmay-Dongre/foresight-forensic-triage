import lightgbm as lgb
import thrember

MODEL_PATH = r"C:\Users\Tanmay Dongre\OneDrive\Desktop\Cyber security\models\ember\EMBER2024_PE.model"

# Change this to any harmless Windows .exe you want to test
PE_PATH = r"C:\Windows\System32\notepad.exe"

# Load pretrained EMBER2024 PE model
model = lgb.Booster(model_file=MODEL_PATH)

# Read executable
with open(PE_PATH, "rb") as f:
    file_data = f.read()

# Run EMBER
score = thrember.predict_sample(model, file_data)

print("=" * 50)
print("EMBER2024 PE ANALYSIS")
print("=" * 50)
print(f"File:  {PE_PATH}")
print(f"Size:  {len(file_data):,} bytes")
print(f"Score: {score}")
print("=" * 50)
import joblib

MODEL_FILE = "ids_model.pkl"

model = joblib.load(MODEL_FILE)

print("=" * 60)
print("AI-IDS MODEL VERIFICATION")
print("=" * 60)

print("\nModel type:")
print(type(model))

print("\nModel classes:")
print(model.classes_)

print("\nPipeline steps:")
print(model.named_steps)

print("\nModel loaded successfully!")
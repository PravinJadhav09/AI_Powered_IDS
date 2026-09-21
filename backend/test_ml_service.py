from services.ml_service import load_model


print("=" * 60)
print("AI-IDS ML SERVICE TEST")
print("=" * 60)

model = load_model()

print("\nModel type:")
print(type(model))

print("\nModel classes:")
print(model.classes_)

print("\nML service is working correctly!")
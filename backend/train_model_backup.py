import numpy as np
from sklearn.ensemble import IsolationForest
import joblib

# Sample normal system behaviour data
# [CPU, Memory, Network KB/s]

normal_data = np.array([
    [10, 30, 50],
    [15, 35, 60],
    [20, 40, 70],
    [25, 45, 80],
    [30, 50, 90],
    [12, 32, 55],
    [18, 38, 65],
    [22, 42, 75]
])

model = IsolationForest(contamination=0.1)

model.fit(normal_data)

joblib.dump(model,"ids_model.pkl")

print("Isolation Forest IDS model trained and saved")
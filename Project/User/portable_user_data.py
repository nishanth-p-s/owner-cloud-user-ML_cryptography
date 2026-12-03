import numpy as np
import os

USER_DIR = "Project/User/Data"
OUTPUT_DIR = "Project/User/portable_test_data"

os.makedirs(OUTPUT_DIR, exist_ok=True)

# Load User dataset
X = np.load(f"{USER_DIR}/X.npy", mmap_mode="r")
y = np.load(f"{USER_DIR}/y.npy", mmap_mode="r")

# Select 5 samples
X_test = X[:5]
y_test = y[:5]

# Save them
np.save(f"{OUTPUT_DIR}/X.npy", X_test)
np.save(f"{OUTPUT_DIR}/y.npy", y_test)

print("Portable test data saved!")
print("X shape:", X_test.shape)
print("y shape:", y_test.shape)
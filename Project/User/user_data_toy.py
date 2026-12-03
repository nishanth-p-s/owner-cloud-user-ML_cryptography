# Don't use this code for anything, This is just to create toy X values from the original dataset D


import numpy as np

data_file_path = "Project/Owner/sleep_windows.npz"
data = np.load(data_file_path)

X = data["X"]
y = data["y"]
print(len(X))
print(X[0].shape)

X = X.reshape(len(X), -1)
print(X[0].shape)

START = 1022

X = X[START:START+50]

print(y[START:START+50])

np.savez_compressed(
    "Project/User/sleep_windows_user.npz",
    X=X
)

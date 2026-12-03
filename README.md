# Secure Sleep-Stage Classification Service (Project V5)

This project is a three-party, privacy-focused machine-learning demo. An **Owner** trains a sleep-stage classifier on EEG data and deploys it to a **Cloud** server. Registered **Users** can send EEG windows to the Cloud and get predictions back. All traffic between the parties is wrapped in a custom hybrid-encryption protocol (RSA-OAEP + HKDF + ChaCha20 + HMAC-SHA256) with replay protection, and users must be approved by the Owner before they can query the model.

> **Status:** See [Security notes](#security-notes) before deploying anything beyond your own machine.

---

## Table of contents

1. [What it does](#what-it-does)
2. [Architecture](#architecture)
3. [Project structure](#project-structure)
4. [Requirements](#requirements)
5. [Installation](#installation)
6. [Running the project](#running-the-project)
7. [Using the web interface (walkthrough)](#using-the-web-interface-walkthrough)
8. [Data formats](#data-formats)
9. [The model](#the-model)
10. [API reference](#api-reference)
11. [Keys and configuration](#keys-and-configuration)
12. [Troubleshooting](#troubleshooting)
13. [Security notes](#security-notes)
14. [Known issues](#known-issues)

---

## What it does

| Role | Responsibilities |
|------|------------------|
| **Owner** | Trains the model from an uploaded `.npz` dataset, encrypts and deploys it to the Cloud, approves or rejects user registrations, removes users. |
| **Cloud** | Stores the deployed model, user accounts and pending requests (SQLite), authenticates users (JWT), decrypts queries, runs inference, encrypts the result for the user, and stores optional user feedback. |
| **User** | Registers (encrypted request), waits for Owner approval, logs in, uploads EEG input (`X.npy`), receives a predicted sleep stage, and can submit feedback on predictions. |

The classifier predicts one of six sleep stages from 30-second, 2-channel EEG windows: `W`, `1`, `2`, `3`, `4`, `R` (REM).

## Architecture

```
                    +-------------------+
                    |   Web frontend    |   static HTML/JS (port 5500)
                    +---------+---------+
              Owner pages     |     User pages
          +-------------------+--------------------+
          v                                        v
 +-------------------+                    +-------------------+
 |  Owner API :8001  |                    |  User API  :8003  |
 |  Owner/owner.py   |                    |  User/user_api.py |
 +---------+---------+                    +---------+---------+
           |  encrypted model + config                |  encrypted register / login / query
           |  owner API-key header                    |  JWT bearer token
           +------------------+  +--------------------+
                              v  v
                    +-------------------+
                    |  Cloud API :8002  |
                    |  Cloud/cloud.py   |
                    |  SQLite + model   |
                    +-------------------+
```

Four processes run side by side: three FastAPI servers (Owner, Cloud, User) and a static file server for the frontend.

| Component | Default address | Start command (run inside its folder) |
|-----------|-----------------|----------------------------------------|
| Owner API | `http://127.0.0.1:8001` | `uvicorn owner:app --port 8001` |
| Cloud API | `http://127.0.0.1:8002` | `uvicorn cloud:app --port 8002` |
| User API  | `http://127.0.0.1:8003` | `uvicorn user_api:app --port 8003` |
| Frontend  | `http://127.0.0.1:5500` | `python -m http.server 5500` |

> The frontend **must** be served from port **5500** (`localhost` or `127.0.0.1`); that is the only origin the three backends allow through CORS.

## Project structure

```
Project_V5/
├── requirements.txt            # Pinned dependency list (UTF-16 encoded)
├── requirements_extra.txt      # Short, unpinned list of the core packages
├── inspect_data.py             # Helper: inspect raw Sleep-EDF (.edf) files with MNE
├── All_Keys/                   # RSA keys for each party
│   ├── Cloud/   cloud_public.txt, cloud_private.json
│   ├── Owner/   owner_public.txt, owner_private.json
│   └── User/    public.json, private.json
├── Cloud/
│   ├── cloud.py                # Cloud FastAPI app + crypto protocol
│   ├── cloud_nn.py             # Model definition + inference
│   ├── utils.py                # JWT auth, preprocessing, SQLite helpers
│   ├── verifications.py        # Owner API-key check
│   ├── request_classes.py      # Pydantic request models
│   ├── database_utils.py       # Helper: list tables in a SQLite DB
│   ├── deployed_model/         # sleep_model.pth + model_config.json (served model)
│   └── cloud_user_data/        # cloud.db (SQLite) and legacy JSON stores
├── Owner/
│   ├── owner.py                # Owner FastAPI app (build, deploy, approve users)
│   ├── neuralnetwork.py        # Model definition, training and test loops
│   ├── preprocess.py           # Label encoding, train/test split, standardisation
│   ├── utils.py                # Saves model weights + config
│   ├── sleep_windows.npz       # Training dataset (X, y)
│   ├── sleep_model.pth         # Trained weights
│   └── model_config.json       # Model sizes, normalisation stats, label map
├── User/
│   ├── user_api.py             # Local User FastAPI app (talks to the Cloud)
│   ├── user_requests.py        # Encrypted register / login / query / feedback client
│   ├── fake_user_creation.py   # Generates 10 fake test users
│   ├── fake_user_data.json     # Pre-generated fake users
│   ├── portable_test_data/     # X.npy (5 sample windows) + y.npy, ready to upload
│   └── sleep_windows_user.npz  # 50 flattened toy windows
└── frontend/
    ├── index.html              # Landing page (choose Owner or User)
    ├── owner-login.html, owner-dashboard.html, owner.html, cloud.html
    ├── login.html, signup.html, dashboard.html
    ├── common.js, common.css, owner.css, user.css
    ├── owner-config.js         # OWNER_URL  (http://127.0.0.1:8001)
    └── user-config.js          # CLOUD_URL (8002) and USER_URL (8003)
```

You may find `__pycache__/` directories and various `anti_replay.sqlite3` files in the folders, but they are not needed (they are re-created automatically).

## Requirements

### Software

| Requirement | Version | Notes |
|-------------|---------|-------|
| **Python** | **3.12 or newer** | `User/user_requests.py` uses a nested-quote f-string that is a syntax error before 3.12. The project has been byte-compiled on 3.12, 3.13 and 3.14. |
| pip | recent | Needed to install dependencies. |
| A modern web browser | any | For the frontend. |
| Disk space | ~1.5 GB free | Mostly for PyTorch. |
| RAM | 4 GB+ | Training uses a small fully connected network; a GPU is **not** required. |

### Python libraries

Core packages actually imported by the code:

| Package | Used for |
|---------|----------|
| `fastapi`, `uvicorn` | The three backend servers |
| `python-multipart` | File uploads (dataset, model packets) |
| `pydantic` | Request validation |
| `requests` | Server-to-server calls |
| `torch` | Model training and inference |
| `numpy` | Data handling |
| `scikit-learn` | Train/test split |
| `PyJWT` | Login tokens (`import jwt`) |
| `mne` | Only for `inspect_data.py` (reading raw EDF recordings) |

The encryption layer (RSA-OAEP, HKDF, ChaCha20, HMAC) is implemented from scratch using only the Python standard library, so no `cryptography` package is needed.

## Installation

```bash
# 1. Go to the project folder
cd Project_V5

# 2. Create and activate a virtual environment (recommended)
python -m venv venv
source venv/bin/activate          # Linux / macOS
venv\Scripts\activate             # Windows (cmd / PowerShell)

# 3. Install the dependencies
pip install -r requirements.txt
```

Notes:

- `requirements.txt` is saved as **UTF-16**. Recent versions of pip read it correctly; if yours complains, convert it first:
  `iconv -f UTF-16 -t UTF-8 requirements.txt > requirements_utf8.txt` and install from that file.
- `requirements.txt` pins exact versions (e.g. `torch==2.14.1`, `numpy==2.5.4`). If pip cannot find a pinned version for your platform, install unpinned core packages instead.
- Verify the setup:
  ```bash
  python -c "import fastapi, uvicorn, torch, numpy, sklearn, jwt, requests; print('OK')"
  ```

## Running the project

Open **four terminals**, activate the virtual environment in each, and start the components below. **Each server must be started from inside its own folder**, because the code uses relative paths such as `../All_Keys/...`, `deployed_model/` and `anti_replay.sqlite3`.

**Terminal 1 — Cloud (start this first)**
```bash
cd Project_V5/Cloud
uvicorn cloud:app --port 8002
```

**Terminal 2 — Owner**
```bash
cd Project_V5/Owner
uvicorn owner:app --port 8001
```

**Terminal 3 — User**
```bash
cd Project_V5/User
uvicorn user_api:app --port 8003
```

**Terminal 4 — Frontend**
```bash
cd Project_V5/frontend
python -m http.server 5500
```

Then open **http://127.0.0.1:5500** in your browser.

Optional: add `--reload` to a `uvicorn` command while developing, and visit `http://127.0.0.1:<port>/docs` for the interactive Swagger UI of any backend.

> **Quick start:** the repository already ships with a trained model in `Cloud/deployed_model/`, generated keys in `All_Keys/`, and sample data, so you can skip straight to the *User* part of the walkthrough without building or deploying anything.

## Using the web interface (walkthrough)

### A. Owner workflow

1. On the landing page choose **Owner**.
2. Sign in with the Owner ID and API key. The default development credentials are defined in `Cloud/verifications.py` (and `Owner/owner.py`); **change them** before sharing the project. The Cloud checks the same pair on every owner request, so keep both files in sync.
3. **Build model** — upload a `.npz` dataset (see [Data formats](#data-formats); `Owner/sleep_windows.npz` works) and click *Start training*. Training runs in the background (200 epochs, Adam). When it finishes, `Owner/sleep_model.pth` and `Owner/model_config.json` are written.
4. **Deploy model** — encrypts the model and config with the Cloud's public key and uploads them. The Cloud stores them in `Cloud/deployed_model/`.
5. **Approve users** — shows pending registrations; approve or reject each and submit the decisions.
6. **Manage users** — list approved users and remove any of them.

### B. User workflow

1. On the landing page choose **User**, then **Request account** (`signup.html`) and fill in name, phone, e-mail, password and a user ID. The request is encrypted and sent to the Cloud.
2. Wait for the Owner to approve it. Use **Check status** on the same page; once approved you receive your Cloud **UID**.
3. **Sign in** with your UID and password. A JWT token (valid 30 minutes) is issued.
4. On the dashboard, upload an **`X.npy`** file (try `User/portable_test_data/X.npy`) and click *Upload and Run Query*. The prediction (class index, stage name and raw outputs) appears below.
5. Optionally enter feedback on a prediction; it is stored in the Cloud database.

### C. Command-line alternative

You can also exercise the same endpoints directly with `curl` or the Swagger UI at `/docs` on each server.

## Data formats

**Training dataset (`.npz`, uploaded by the Owner)**

| Array | Shape | Type | Description |
|-------|-------|------|-------------|
| `X` | `(N, 2, 3000)` | float32 | N windows, 2 EEG channels, 3000 samples each |
| `y` | `(N,)` | string | One of `Sleep stage W`, `Sleep stage 1`, `Sleep stage 2`, `Sleep stage 3`, `Sleep stage 4`, `Sleep stage R` |

The bundled `Owner/sleep_windows.npz` has 2,650 windows and is heavily imbalanced (1,997 `W`, 250 stage 2, 125 `R`, 119 stage 4, 101 stage 3, 58 stage 1).

**Query input (`.npy`, uploaded by the User)**

An array that reshapes to `(n, 6000)`; in practice `(n, 2, 3000)`, the same layout as the training `X`. `User/portable_test_data/X.npy` has shape `(5, 2, 3000)` (labels in `y.npy`).

The Cloud standardises inputs using the `mean` and `std` stored in `model_config.json`, so you never normalise queries yourself.

## The model

A small fully connected network (`SimpleModel`):

```
input (6000 = 2 channels x 3000 samples) -> Linear(6000, 64) -> ReLU -> Linear(64, 6)
```

- Loss: cross-entropy; optimiser: Adam (learning rate 0.0005); 200 epochs in the Owner API.
- Split: 80 % train / 20 % test, stratified, `random_state=42`; standardisation uses training statistics only.
- Output: argmax over six classes, mapped back to a stage name through the `label_map` in `model_config.json`.

The Owner and Cloud each hold a copy of the model class (`Owner/neuralnetwork.py`, `Cloud/cloud_nn.py`). If you change the architecture, change **both**.

`inspect_data.py` is a small helper that loads a raw Sleep-EDF recording (`SC4001E0-PSG.edf`) and its hypnogram with MNE. Those `.edf` files are **not** included; place them next to the script if you want to run it.

## API reference

### Owner API (`:8001`)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/build_model` | Upload a `.npz` dataset and start training (background task) |
| GET | `/build_status` | `idle` / `running` / `done` / `error` |
| GET | `/model_info` | Size and modified time of the model and config files |
| POST | `/deploy` | Encrypt the model + config and send them to the Cloud |
| GET | `/pending_user_requests` | Pending registrations (proxied from the Cloud) |
| POST | `/owner_decision` | Approve or reject pending registrations |
| GET | `/users` | List approved users (passwords removed) |
| POST | `/remove_user` | Remove a user |

### Cloud API (`:8002`)

| Method | Endpoint | Auth | Purpose |
|--------|----------|------|---------|
| POST | `/register` | none (encrypted body) | Submit a registration request |
| POST | `/registration_status` | none | Check approval status |
| POST | `/login` | none (encrypted body) | Returns a JWT |
| POST | `/query` | JWT bearer token | Encrypted inference request |
| POST | `/submit_feedback` | JWT bearer token | Store feedback + input for a prediction |
| POST | `/deploy` | owner credentials | Receive the encrypted model + config |
| GET | `/user_data`, `/pending_user_requests` | owner credentials | Owner-only listings |
| POST | `/owner_decision`, `/remove_user` | owner credentials | Owner-only actions |

### User API (`:8003`)

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/register` | Encrypt and forward a registration |
| POST | `/registration_status` | Check approval |
| POST | `/login` | Log in and obtain a token |
| POST | `/query` | Encrypt `X`, send to the Cloud, decrypt the prediction |

## Keys and configuration

**Keys.** Ready-made RSA-2048 key pairs are included in `All_Keys/`:

| File | Format |
|------|--------|
| `Cloud/cloud_public.txt`, `Owner/owner_public.txt` | Text: `e:n` (public exponent and modulus, decimal) |
| `Cloud/cloud_private.json`, `Owner/owner_private.json` | JSON: `{"d": ..., "n": ...}` |
| `User/private.json` | JSON: `{"d": ..., "n": ...}` |
| `User/public.json` | JSON: `{"sender": ..., "e": ..., "d": ...}` — note that the **modulus is stored under the key `"d"`** here; the code reads it that way |

To generate fresh keys, use `generate_rsa_keys()` (defined in `Owner/owner.py`, `Cloud/cloud.py` and `User/user_requests.py`; it returns `((e, n), (d, n))`) and write the files in the formats above. After regenerating, restart all servers, and re-deploy the model if you changed the Cloud keys. The built-in `init_device()` helpers write to a hard-coded `Project/...` path and are disabled by default.

**Configuration (edit in source).**

| Setting | Where |
|---------|-------|
| Backend URLs seen by the browser | `frontend/owner-config.js`, `frontend/user-config.js` (note: `frontend/dashboard.html` also hard-codes `http://127.0.0.1:8003`) |
| Server-to-server URLs (`127.0.0.1:8002`) | `Owner/owner.py`, `User/user_requests.py` |
| Allowed frontend origins (CORS) | `FRONTEND_PORTS` in `Cloud/cloud.py`; `allow_origins` in `Owner/owner.py` and `User/user_api.py` |
| JWT secret, algorithm, 30-minute expiry | `Cloud/cloud.py` and `Cloud/utils.py` |
| Owner ID / API key | `Cloud/verifications.py`, `Owner/owner.py` |
| Replay window (60 s) | `REPLAY_WINDOW_SECONDS` in each crypto module |

## Troubleshooting

| Symptom | Likely cause and fix |
|---------|----------------------|
| `ModuleNotFoundError: No module named 'jwt'` | `PyJWT` isn't installed in the active environment. Re-run `pip install -r requirements.txt` (or `pip install PyJWT`). |
| `SyntaxError` in `user_requests.py` | Python older than 3.12. Upgrade Python. |
| `ModuleNotFoundError: utils`, `cloud_nn`, `preprocess`, … | You started `uvicorn` from the wrong folder. `cd` into `Cloud/`, `Owner/` or `User/` first. |
| `FileNotFoundError` for `../All_Keys/...` or `deployed_model/...` | Same cause: wrong working directory, or the `All_Keys` folder is missing. |
| Browser shows *"Cannot reach http://127.0.0.1:800x… check CORS"* | That backend isn't running, or the frontend isn't served from port 5500. |
| *"Replay attack validation failure: packet already used"* | A packet can only be accepted once within 60 s. Retry the action; don't resend the same payload. |
| *"Security violation: Packed message timestamp has expired"* | Machine clocks differ by more than 60 s, or a payload is stale. Re-run the action. |
| *"Cryptographic verification rejected"* / integrity tag failed | Keys in `All_Keys/` don't match (e.g. regenerated one side only). Make sure all parties use the same set of keys, then re-deploy. |
| Deploy returns 404 about the Cloud public key | `All_Keys/Cloud/cloud_public.txt` missing, or Owner started from the wrong folder. |
| Deploy returns 401 | Owner ID / API key in `Owner/owner.py` doesn't match `Cloud/verifications.py`. |
| Query returns 401 | JWT expired (30 min) or missing: log in again. |
| `409 A build is already running` | Wait for training to finish (check `/build_status`). |
| `Address already in use` | Another process owns the port; stop it or choose a different `--port` (and update the config files). |
| `pip` cannot read `requirements.txt` | Convert it from UTF-16 to UTF-8 (see [Installation](#installation)). |

## Security notes

This project is a learning/demo system. Before using it for anything real:

- **Custom cryptography.** The RSA-OAEP, HKDF and ChaCha20 code is hand-written and has not been audited. For production, use a vetted library (for example `cryptography`) or TLS.
- **Secrets are in the source and the repository.** The JWT signing secret and the Owner API key are hard-coded, and all private keys (`All_Keys/*/*private*`) are included. Treat them as compromised: regenerate keys, move secrets to environment variables, and never commit private keys. Add them to `.gitignore`.
- **Plain-text test data.** `User/fake_user_data.json` contains fake users with plain-text passwords, and `Cloud/cloud_user_data/` holds the SQLite database. Don't reuse real credentials.
- **Localhost only.** All services bind to localhost, use plain HTTP and allow only `localhost:5500` / `127.0.0.1:5500` through CORS. Don't expose them to a network as-is.

## Known issues

- The helper scripts `User/fake_user_creation.py`, `User/portable_user_data.py` and `User/user_data_toy.py` use paths beginning with `Project/...`; run them from the directory that *contains* a folder named `Project`, or edit the paths. They are not needed to run the application.
- The Cloud's `/query` handler loads its private key from `All_Keys/Cloud/cloud_private.json`; no other copy is read.
- The Owner dashboard's *New data* and *Rebuild model* buttons are placeholders and are disabled.
- Large generated files (`*.npz`, `*.pth`, `__pycache__/`, `*.sqlite3`) make the project folder big; keep them out of version control.

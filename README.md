# Autonomous Cyber Defense

**Multi-Agent AI Threat Detection & Response System**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Scikit--Learn](https://img.shields.io/badge/scikit--learn-1.6%2B-F7931E.svg)](https://scikit-learn.org/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB.svg)](https://react.dev/)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57.svg)](https://www.sqlite.org/)

An AI-powered cybersecurity simulation platform that evaluates network traffic using three independently trained Random Forest agents, a strict 2-of-3 majority voting consensus engine, in-memory virtual mitigation, and an interactive React monitoring dashboard. Built as an academic research and demonstration simulation, the system processes benchmark traffic from the NSL-KDD dataset within a single application process to explore fault-tolerant multi-agent threat detection.

---

## Dashboard Preview

<!-- Screenshots can be added to docs/screenshots/ and linked here -->
> *Dashboard preview images can be captured from the local React interface (`http://127.0.0.1:5173`) and placed in `docs/screenshots/`:*
> - **Overview Dashboard:** `docs/screenshots/overview.png` — Real-time detection metrics, threat status, and recent verdicts.
> - **Traffic Analysis:** `docs/screenshots/traffic_analysis.png` — Sample inspection, raw feature view, and source simulation.
> - **Security Agents:** `docs/screenshots/security_agents.png` — Agent availability toggles and interactive consensus voting topology.

---

## Project Highlights

- **Three Independent Agents:** Heterogeneous Random Forest classifiers trained with varied tree depths and bootstrap subsets.
- **Strict 2-of-3 Consensus:** Requires majority agreement to confirm threats, preventing single-agent false alarms from triggering defensive actions.
- **Five-Class Attack Classification:** Dedicated multiclass Random Forest identifies attack families (Normal, DoS, Probe, R2L, U2R).
- **Virtual Source Mitigation:** In-memory blocklist drops recurring traffic from blocked synthetic sources before inference.
- **Prerecorded Traffic Replay:** Background worker streams batches of 5–50 NSL-KDD records with configurable intervals.
- **Adversarial Challenge Mode:** Dry-run fault-injection testing consensus stability under single- or multi-agent vote corruption.
- **Persistent Incident History:** SQLite repository with Write-Ahead Logging (WAL) for querying, filtering, and exporting incident records.
- **Interactive Monitoring Dashboard:** Modern React interface featuring dark and light themes, logical topology views, and confusion matrix exploration.

---

## How It Works

The detection pipeline processes each network traffic record through five sequential stages:

```
[Traffic Sample] ──> [1. Blocklist Check] ──> [2. Preprocessing] ──> [3. Agent Inference] ──> [4. Consensus Voting] ──> [5. Mitigation & Logging]
```

1. **Traffic Selection:** A prerecorded 41-feature NSL-KDD record is selected manually or streamed by the automated replay engine with an attached synthetic source identifier.
2. **Pre-Mitigation Check & Preprocessing:** The system checks whether the synthetic source identifier is already present in the in-memory blocklist. If already blocked, the traffic is dropped immediately. If permitted, the 41 network features are transformed using the saved `ColumnTransformer` preprocessor.
3. **Independent Agent Classification:** All available (online) Random Forest agents independently classify the preprocessed feature vector as normal (`0`) or malicious (`1`) and estimate malicious class probabilities.
4. **Consensus Evaluation:** The consensus engine aggregates agent predictions using a strict 2-of-3 malicious-vote threshold. If fewer than two agents are online, the system safely falls back to a non-blocking `FAIL_SAFE` mode.
5. **Mitigation Decision & Incident Logging:** If consensus confirms a threat (>= 2 malicious votes), the source identifier is added to the virtual blocklist. A separate multiclass model predicts the specific attack family (Normal, DoS, Probe, R2L, or U2R). The complete event—including individual votes, probabilities, consensus verdict, and latency—is committed to the SQLite database.

> **Note on Multiclass Classification:** The 5-class attack-family model runs alongside the pipeline to provide contextual incident classification. It does not cast a vote in the binary threat consensus.

---

## Architecture Overview

All agents and services execute within a **single Python process** and communicate via in-process application logic rather than a distributed network protocol.

```text
                     +---------------------------------------+
                     |         NSL-KDD Traffic Record        |
                     |         + Synthetic Source ID         |
                     +-------------------+-------------------+
                                         |
                                         v
                         +-------------------------------+
                         |    Pre-Mitigation Filter      |
                         | (In-Memory Virtual Blocklist) |
                         +---------------+---------------+
                                         |
                       [Not Blocked]     |     [Already Blocked]
                             +-----------+-----------+
                             |                       |
                             v                       v
               +---------------------------+    +------------------+
               |   Feature Preprocessor    |    |  Traffic Dropped |
               | (Fitted ColumnTransformer)|    +------------------+
               +-------------+-------------+
                             |
             +---------------+---------------+
             |               |               |
             v               v               v
     +---------------+---------------+---------------+
     |    Agent 1    |    Agent 2    |    Agent 3    |
     |   (Model A)   |   (Model B)   |   (Model C)   |
     +-------+-------+-------+-------+-------+-------+
             |               |               |
             +---------------+---------------+
                             |
                             v
               +---------------------------+
               |     Consensus Engine      |
               | (Strict 2-of-3 Threshold) |
               +-------------+-------------+
                             |
            [Threat >= 2]    |    [Normal / Fail-Safe]
                    +--------+--------+
                    |                 |
                    v                 v
     +--------------------------+  +--------------------------+
     | Virtual Mitigation Engine|  |    Traffic Permitted     |
     | (Update Blocklist & Log) |  +--------------------------+
     +--------------------------+
                    |
                    v
     +--------------------------+
     | Multiclass Classifier    |
     | (Attack Family: DoS,     |
     |  Probe, R2L, U2R)        |
     +--------------------------+
                    |
                    v
     +--------------------------+
     | SQLite Incident Database |
     | (WAL Mode, Thread-Safe)  |
     +--------------------------+
```

An architecture diagram is also stored at [`docs/architecture_diagram.png`](docs/architecture_diagram.png).

---

## Detailed Features

### Multi-Agent Detection
- **Diverse Classifiers:** Three Scikit-Learn Random Forest models (`model_a.joblib`, `model_b.joblib`, `model_c.joblib`) trained on stratified subsets of NSL-KDD training data with varying hyperparameters (max depth: 12, 16, 20; estimators: 60, 80, 100).
- **Independent Predictions:** Each agent outputs a binary prediction, confidence probability, and execution latency without cross-model dependency.

### Consensus-Based Decision Making
- **Strict 2-of-3 Quorum:** Requires at least two malicious classifications among configured agents before initiating defensive action.
- **Disagreement Handling:** Resolves split votes (2–1) and tracks disagreement frequency across traffic streams.
- **Agent Availability Controls:** Individual agents can be toggled offline to simulate node failure or maintenance.
- **Fail-Safe Quorum:** When fewer than two agents are online, consensus cannot be reliably established; the engine defaults to `FAIL_SAFE` (traffic permitted) to avoid unwarranted disruptions.

### Attack-Family Classification
- **Dedicated 5-Class Model:** `multiclass_model.joblib` maps traffic into five standard NSL-KDD categories:
  - **Normal:** Benign network traffic.
  - **DoS:** Denial of Service (e.g., `smurf`, `neptune`, `back`).
  - **Probe:** Surveillance and port scanning (e.g., `satan`, `ipsweep`, `portsweep`).
  - **R2L:** Unauthorized remote-to-local access (e.g., `warezclient`, `guess_passwd`).
  - **U2R:** Unauthorized user-to-root privilege escalation (e.g., `buffer_overflow`, `rootkit`).

### Virtual Mitigation
- **In-Memory Blocklist:** Thread-safe set storing blocked synthetic source identifiers with blocking timestamps and consensus rationales.
- **Early Dropping:** Previously blocked sources are short-circuited at the pre-mitigation filter stage, bypassing model inference.
- **Management Controls:** Blocked sources can be inspected, individually unblocked, or globally reset through the API and dashboard.

### Automated Traffic Replay
- **Controlled Ingestion:** Streams batches of 5 to 50 records from the held-out test dataset in a dedicated background worker thread.
- **Configurable Cadence:** Adjustable replay pacing between 0.02 and 2.0 seconds per event.
- **Traffic Filters:** Replay streams can be constrained to `mixed`, `normal`, or `malicious` records.

### Challenge Mode (Fault Injection)
A dedicated evaluation tool to observe how the consensus engine responds to agent failure or adversarial corruption without altering live state:
- **Normal Operation (`none`):** Unperturbed baseline evaluation.
- **One Faulty Agent (`one_fault`):** Simulates an inverted decision on Agent 2; consensus maintains the correct system-level verdict when remaining agents agree.
- **Two Faulty Agents (`two_faults`):** Simulates inverted decisions on Agents 2 and 3 to demonstrate quorum breakdown under correlated compromise.

> **Dry-Run Isolation:** Challenge Mode does not write to the SQLite incident database or add entries to the active blocklist.

### Incident History and Analytics
- **ACID Incident Persistence:** Evaluated records are stored in SQLite using short-lived connections and WAL mode.
- **Inspection Drawer:** Detailed record inspection displaying the 41 original network attributes alongside agent votes.
- **Performance Analytics:** In-browser accuracy comparisons, confusion matrix breakdown, and CSV report export.

---

## Machine Learning Evaluation

All models were evaluated strictly on the official held-out **NSL-KDD `KDDTest+`** split (22,544 records: 9,711 Normal, 12,833 Malicious) using the saved preprocessing pipeline (`preprocessor.joblib`) without data leakage.

### Performance Summary

| Model | Accuracy | Precision | Recall | F1-Score | FPR |
|:---|---:|---:|---:|---:|---:|
| Agent A | 76.39% | 96.79% | 60.54% | 74.49% | 2.66% |
| Agent B | 77.06% | 96.82% | 61.73% | 75.39% | 2.68% |
| Agent C | 76.17% | 96.61% | 60.25% | 74.22% | 2.79% |
| **3-Agent Consensus** | **76.34%** | **96.73%** | **60.47%** | **74.42%** | **2.70%** |

### Confusion Matrix (3-Agent Consensus)

| | Predicted Normal | Predicted Threat | Total |
|:---|---:|---:|---:|
| **Actual Normal** | 9,449 (TN) | 262 (FP) | 9,711 |
| **Actual Threat** | 5,073 (FN) | 7,760 (TP) | 12,833 |

- **Agent Disagreement Rate:** 2.09% (472 of 22,544 test samples resulted in a split 2–1 vote).
- **Consensus Latency:** ~0.00003 ms per sample.

### Key Observations
1. **Low False Alarm Rate:** With a false-positive rate of 2.70% and precision of 96.73%, the consensus mechanism strongly limits false alarms—a crucial requirement in automated defensive environments.
2. **Zero-Day Attack Distribution:** The official `KDDTest+` benchmark intentionally introduces 17 novel attack types absent from the training partition (`KDDTrain+`). This explains the ~60.5% recall on held-out test data, reflecting the known difficulty of generalizing to unseen attack classes in this benchmark.
3. **Role of Consensus:** The 3-agent ensemble is designed for **fault tolerance and Byzantine stability** (ensuring no single malfunctioning or compromised agent can unilaterally drop benign traffic) rather than artificial accuracy gains over individual models.

---

## Getting Started

### Prerequisites
- **Python:** Version 3.10 or higher
- **Node.js:** Version 18 or higher (with npm)
- **Git**

### 1. Clone the Repository
```bash
git clone https://github.com/ar7205/autonomous-cyber-defense.git
cd autonomous-cyber-defense
```

### 2. Dataset Setup
Download the NSL-KDD dataset from the [University of New Brunswick CIC](https://www.unb.ca/cic/datasets/nsl.html) and place the text files in `backend/data/`:
- `backend/data/KDDTrain+.txt`
- `backend/data/KDDTest+.txt`

*(Raw dataset files are excluded from Git repository tracking via `.gitignore`).*

### 3. Backend Setup
```bash
# Create and activate virtual environment
python -m venv .venv
# On Windows (PowerShell):
.venv\Scripts\activate
# On Linux/macOS:
source .venv/bin/activate

# Install Python dependencies
pip install -r backend/requirements.txt

# Run backend unit and integration tests
python -m pytest backend/tests -q
```

### 4. Start the Backend API
Run Uvicorn with a single worker to preserve in-memory simulation state:
```bash
python -m uvicorn backend.src.api:app --host 127.0.0.1 --port 8000 --workers 1
```
- Interactive Swagger Documentation: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Health Endpoint: [http://127.0.0.1:8000/api/health](http://127.0.0.1:8000/api/health)

### 5. Frontend Setup
In a separate terminal window:
```bash
cd frontend

# Set up local environment variables
cp .env.example .env

# Install Node dependencies
npm install

# Start development server
npm run dev
```
Open [http://127.0.0.1:5173](http://127.0.0.1:5173) in your browser to view the dashboard.

---

## Running Verification

To independently reproduce the evaluation metrics reported in this document:
```bash
# Evaluate individual Random Forest models on KDDTest+
python -m backend.src.evaluate

# Evaluate 3-agent consensus on KDDTest+
python -m backend.src.ensemble_eval
```

---

## Project Limitations

- **Simulation Boundary:** Operates strictly as an application-level simulation. It evaluates network packet feature vectors using synthetic source identifiers and does not interact with physical network interfaces or host-level firewalls (`iptables`, `nftables`, Windows Filtering Platform).
- **Prerecorded Data:** Relies on static benchmark records rather than real-time network packet capture (PCAP) or live traffic telemetry.
- **In-Process Execution:** Security agents run in a single Python process; communication is handled via direct function calls rather than distributed message brokers.

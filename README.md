# Autonomous Cyber Defense

**Multi-Agent AI Threat Detection & Response System**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.6%2B-F7931E.svg)](https://scikit-learn.org/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB.svg)](https://react.dev/)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57.svg)](https://www.sqlite.org/)
[![OpenCV](https://img.shields.io/badge/OpenCV-Computer%20Vision-5C3EE8.svg)](https://opencv.org/)

Autonomous Cyber Defense is an academic cybersecurity simulation platform combining three independently trained Random Forest agents, strict 2-of-3 majority-voting consensus, five-class attack-family classification, virtual mitigation, automated traffic replay, and an interactive React dashboard. It also integrates OpenCV-based physical security monitoring for local webcam motion and restricted-zone intrusion detection.

Network-threat detection operates on prerecorded benchmark records from the NSL-KDD dataset with simulated in-memory mitigation. All three AI agents execute within a single Python process and communicate through in-process application logic rather than across physically distributed machines.

---

## Dashboard Preview

### Traffic Analysis
![Traffic Analysis](docs/screenshots/traffic-analysis.png)

### Multi-Agent Network Visualization
![Network Traffic Visualization](docs/screenshots/security-agents.png)

### Automated Attack Replay
![Attack Replay](docs/screenshots/attack-replay.png)

---

## Project Highlights

- Three independently trained Random Forest agents for binary network-threat classification
- Strict 2-of-3 majority voting with agent disagreement tracking
- Separate five-class attack-family classification: Normal, DoS, Probe, R2L, and U2R
- In-memory virtual source blocking and mitigation audit trail
- Automated prerecorded traffic replay with configurable batch sizes and intervals
- Agent online/offline controls and fail-safe handling when fewer than two agents are available
- Challenge Mode dry-run testing with one-agent and two-agent fault injection
- Persistent SQLite incident history with inspection drawer and CSV export
- Interactive analytics, model performance comparison, and confusion matrices
- Four-stage Network Traffic Visualization tracing each analyzed record
- OpenCV Physical Security Monitoring with configurable restricted-zone detection

---

## How the Network Detection System Works

Each prerecorded network traffic record moves through five sequential stages:

1. **Traffic Selection:** A 41-feature NSL-KDD test record is selected manually in Traffic Analysis or dispatched by the automated Attack Replay worker with a synthetic source identifier.
2. **Blocklist Check & Preprocessing:** The pre-mitigation filter checks whether the synthetic source is already virtually blocked. Previously blocked sources are dropped immediately before model inference. Eligible records are transformed using the saved `ColumnTransformer` preprocessing pipeline.
3. **Independent Agent Inference:** Each online Random Forest agent (`model_a.joblib`, `model_b.joblib`, `model_c.joblib`) independently predicts Normal (`0`) or Malicious (`1`) along with its estimated malicious probability.
4. **Consensus Voting:** The consensus engine applies a strict 2-of-3 malicious-vote threshold. If fewer than two agents are online, the engine enters fail-safe mode (`INSUFFICIENT_AGENTS` / `FAIL_SAFE`) and pauses automatic virtual blocking.
5. **Simulated Response & Incident Logging:** When consensus confirms a threat, the synthetic source is added to the in-memory virtual blocklist. A separate five-class Random Forest model (`multiclass_model.joblib`) predicts the attack family (Normal, DoS, Probe, R2L, or U2R) without casting an additional vote in binary consensus. Completed evaluations are saved to the local SQLite database.

---

## System Architecture

The application contains two independent pipelines served by the local FastAPI backend and monitored through the React dashboard. The two pipelines do not share ML predictions, consensus votes, or mitigation decisions.

### Network Security Pipeline

```text
NSL-KDD Traffic Record (+ Synthetic Source ID)
        |
        v
Pre-Mitigation Virtual Blocklist Check
   |-- [Already Blocked] --> Traffic Dropped (Inference Skipped)
   |-- [Not Blocked]
        v
Saved Preprocessing Pipeline (ColumnTransformer)
        |
        +-------------------+-------------------+
        v                   v                   v
  Agent 1 (Model A)   Agent 2 (Model B)   Agent 3 (Model C)
        |                   |                   |
        +-------------------+-------------------+
                            v
          Consensus Engine (Strict 2-of-3 Voting)
          |-- [Threat >= 2] --> Virtual Mitigation (Blocklist & Log)
          |-- [Normal / Fail-Safe] --> Traffic Permitted
                            |
                            v
     Separate Attack-Family Classifier (5-Class Random Forest)
                            |
                            v
           SQLite Incident History (WAL Mode)
```

### Physical Security Pipeline

```text
Local Laptop Webcam (Explicit User Activation)
        |
        v
OpenCV Frame Processing (Grayscale, Blur, Background Model, Contours)
        |
        v
Motion & Restricted-Zone Overlap Detection (Multi-Frame Confirmation + Cooldown)
        |
        v
In-Memory Physical Security Alerts & Live MJPEG Preview
```

An architectural overview diagram is also available at [`docs/architecture_diagram.png`](docs/architecture_diagram.png).

---

## Network Traffic Visualization

The **Security Agents** page includes a four-stage **Network Traffic Visualization**:

**Traffic Record → Three AI Agents → Consensus → Virtual Response**

- **Traffic Record:** Displays the analyzed `sample_id`, synthetic `source_id`, protocol/service metadata, and predicted attack family.
- **Three AI Agents:** Each agent node reflects its real prediction (`Threat` or `Normal` with estimated probability) or explicit `Offline` state.
- **Consensus:** Displays the actual malicious and normal vote counts, active agent count, and consensus verdict.
- **Virtual Response:** Displays the resulting simulated action (`Permitted`, `Source virtually blocked`, `Already blocked`, or `Fail-safe · Permitted`).
- **Previously Blocked Sources:** When a source is intercepted by the virtual blocklist, the visualization marks inference and voting as skipped rather than fabricating agent predictions.
- **Scope:** The visualization traces the most recently analyzed event within the single-process simulation rather than live packet streaming between distributed hosts.

---

## OpenCV Physical Security Monitoring

The dashboard includes a **Physical Security** view backed by `backend/src/physical_security.py` and `/api/physical/*` endpoints. Camera monitoring is manually activated and operates independently from NSL-KDD network threat detection.

### Implemented Capabilities

- Local laptop webcam monitoring using OpenCV (Windows `CAP_DSHOW`, `CAP_MSMF`, and default backend fallback across camera indices `0, 1, 2`)
- Motion detection and configurable restricted-zone intrusion monitoring
- Interactive restricted-zone rectangle overlay using normalized `[0.0, 1.0]` coordinates (drag to reposition, quick position presets, width/height sliders, and zone enable/disable toggle)
- Start Monitoring and Stop Camera controls with clean hardware release on stop or server shutdown
- Live in-memory MJPEG camera preview with status-colored zone overlay
- Timestamped in-memory physical-security alerts (`Restricted Zone Breach Detected`, alert type `Restricted Zone Intrusion`) and recent event list

### OpenCV Processing Approach

1. Frames are converted to grayscale and smoothed with a Gaussian blur (`21×21`).
2. A rolling weighted background model (`cv2.accumulateWeighted`) and frame differencing (`cv2.absdiff`) isolate movement while tolerating gradual lighting changes.
3. Binary thresholding, morphological opening/dilation, and contour-area filtering remove minor pixel noise.
4. Significant motion bounding boxes are checked for pixel overlap against the configured restricted region.
5. Alerts require sustained overlap across consecutive frames (`3` frames), enforce a cooldown (`5s`) to prevent duplicate per-frame alerts, and clear automatically after stabilization (`6` calm frames) while keeping the event in recent history.

### Privacy & Operational Clarifications

- Webcam access is explicitly user-controlled and never starts automatically when the backend boots.
- Camera frames are processed locally in memory; video and images are not recorded or uploaded.
- The module detects movement only—it does not perform facial recognition, identify people, or prove that an unauthorized person is present.
- Physical-security alerts are stored in memory and kept completely separate from SQLite NSL-KDD network incidents.
- Live camera monitoring requires the FastAPI backend to run locally with access to a webcam; cloud-hosted backends generally cannot access a user's laptop camera.

---

## Machine Learning Evaluation

All binary classifiers and the 2-of-3 consensus ensemble were evaluated strictly on the official held-out **NSL-KDD `KDDTest+`** partition using the saved preprocessing pipeline (`preprocessor.joblib`) fitted on `KDDTrain+` only.

- **Evaluation Dataset:** NSL-KDD `KDDTest+`
- **Total Records:** 22,544 (9,711 Normal, 12,833 Malicious)
- **Agent Disagreement Rate:** 2.09% (472 of 22,544 records had a split 2–1 vote)

### Performance Comparison

| Model | Accuracy | Precision | Recall | F1-Score | FPR |
|---|---:|---:|---:|---:|---:|
| Agent A | 76.39% | 96.79% | 60.54% | 74.49% | 2.66% |
| Agent B | 77.06% | 96.82% | 61.73% | 75.39% | 2.68% |
| Agent C | 76.17% | 96.61% | 60.25% | 74.22% | 2.79% |
| **Consensus** | **76.34%** | **96.73%** | **60.47%** | **74.42%** | **2.70%** |

### Consensus Confusion Matrix (2-of-3 Majority Voting)

| | Predicted Normal | Predicted Threat | Total |
|---|---:|---:|---:|
| **Actual Normal** | 9,449 (TN) | 262 (FP) | 9,711 |
| **Actual Threat** | 5,073 (FN) | 7,760 (TP) | 12,833 |

### Key Benchmark Findings

- **Strongest Individual Classifier:** Model B achieved the highest individual accuracy (77.06%) and F1-score (75.39%) on `KDDTest+`. Majority voting does not outperform the strongest standalone classifier on this benchmark; its value is preventing a single agent's misclassification or outage from unilaterally determining the final mitigation decision.
- **High Precision & Limited Recall:** Precision remains high (96.73%, FPR 2.70%), while recall is ~60.5% because `KDDTest+` includes 17 novel attack types absent from `KDDTrain+`.
- **Latency Note:** Vectorized consensus vote aggregation itself adds negligible overhead (~0.00003 ms per sample in batch evaluation), which is separate from total Random Forest inference time and per-request FastAPI/HTTP latency.

---

## Testing and Verification

### Automated Verification

- **Backend Tests (`python -m pytest backend/tests -q`):** 76 passed, 0 failed (covering dataset loading, preprocessing, model inference, consensus voting, fail-safe handling, virtual mitigation, traffic replay, SQLite persistence, Challenge Mode, and physical-security zone logic/API).
- **Frontend Production Build (`npm --prefix frontend run build`):** Built cleanly with Vite (`2008` modules transformed, zero errors).
- **ML Evaluation Verification:** Independently reproduced across all 22,544 held-out `KDDTest+` records with zero discrepancies against saved evaluation reports.

### Local Hardware Demonstration

- **OpenCV Physical Security:** Local laptop webcam access, live preview, restricted-zone breach detection, and camera start/stop controls were demonstrated locally on Windows separately from automated pytest runs.

---

## Installation and Usage

### Prerequisites

- Python 3.10+
- Node.js 18+ and npm
- Git
- A local webcam for Physical Security Monitoring (camera hardware is not required for the network-security features)

### 1. Clone the Repository

```bash
git clone https://github.com/ar7205/autonomous-cyber-defense.git
cd autonomous-cyber-defense
```

### 2. Dataset Setup

Download the NSL-KDD dataset from the [University of New Brunswick CIC](https://www.unb.ca/cic/datasets/nsl.html) and place the text files in `backend/data/`:

- `backend/data/KDDTrain+.txt`
- `backend/data/KDDTest+.txt`

*(Raw `.txt` dataset files are excluded from Git tracking via `.gitignore`.)*

### 3. Backend Setup (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r backend/requirements.txt
```

`backend/requirements.txt` includes `opencv-python` alongside FastAPI, scikit-learn, pandas, numpy, and pytest. If you only want to run the network-security features without a webcam, the backend still starts normally even if no camera is available.

Run backend tests:

```powershell
python -m pytest backend/tests -q
```

Start the FastAPI server with a single worker to preserve in-memory simulation state:

```powershell
python -m uvicorn backend.src.api:app --host 127.0.0.1 --port 8000 --workers 1
```

- Swagger UI: `http://127.0.0.1:8000/docs`
- Health Check: `http://127.0.0.1:8000/api/health`

### 4. Frontend Setup

In a second terminal:

```powershell
cd frontend
npm install
npm run dev
```

*(Optional: copy `frontend/.env.example` to `frontend/.env` if you need to customize `VITE_API_BASE_URL`; by default it targets `http://127.0.0.1:8000`.)*

Open `http://127.0.0.1:5173` in your browser.

### 5. Reproduce ML Evaluation (Optional)

```powershell
python -m backend.src.evaluate
python -m backend.src.ensemble_eval
```

---

## Additional Screenshots

- [Fail-Safe Consensus Mode (Fewer Than 2 Agents Online)](docs/screenshots/fail-safe.png)
- [SQLite Incident History & CSV Export](docs/screenshots/incident-history.png)
- [Challenge Mode — Consensus Fault Injection](docs/screenshots/challenge-mode.png)
- [Analytics — Model Performance Comparison](docs/screenshots/analytics-performance.png)
- [Analytics — Attack Families, Timeline & Agent Resilience](docs/screenshots/analytics-threats.png)

---

## Limitations

- **Benchmark Age:** NSL-KDD is a classic academic intrusion-detection benchmark and does not represent modern encrypted enterprise network traffic.
- **Prerecorded Traffic:** Network records are loaded from static NSL-KDD files rather than live packet capture (PCAP).
- **Single-Process Execution:** All three AI agents run inside one Python process via in-process calls rather than across distributed network nodes.
- **Simulated Mitigation:** Virtual source blocking operates strictly in memory using synthetic source identifiers and does not modify OS firewall rules (`iptables`, Windows Filtering Platform, etc.).
- **Multi-Agent Failure Sensitivity:** Strict 2-of-3 majority voting tolerates one faulty or offline agent, but consensus can still produce an incorrect verdict when two agents fail simultaneously.
- **Limited Recall on Novel Attacks:** Test recall on `KDDTest+` is ~60.5% due to unseen attack types absent from training data.
- **OpenCV Physical Security Monitoring:** Uses local motion and contour analysis rather than facial recognition, detects movement rather than identifying unauthorized individuals, and can produce false alerts from sudden lighting changes, shadows, or camera movement. Camera hardware is not required to run the network-security features.

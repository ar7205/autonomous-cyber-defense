# Autonomous Distributed Cyber Defense (AegisSOC)

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18.3-61DAFB.svg)](https://react.dev/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-3.4-38B2AC.svg)](https://tailwindcss.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

An enterprise-grade, single-process multi-agent cybersecurity operations platform. AegisSOC combines three heterogeneous Scikit-Learn Random Forest agents, a strict 2-of-3 majority consensus engine, fail-safe degradation, in-memory virtual mitigation, automated traffic replay, adversarial challenge simulation, and a full-featured real-time React dashboard.

---

## Architecture Overview

AegisSOC evaluates network traffic through an end-to-end multi-agent pipeline designed to prevent single-point-of-failure vulnerabilities in AI-driven security automation:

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
```

An architecture diagram is also available in [`docs/architecture_diagram.png`](docs/architecture_diagram.png).

---

## Key Features

1. **Multi-Agent Consensus Voting:**
   - Three independently parameterized Random Forest agents with varied tree depths and bootstrap subsets.
   - Strict 2-of-3 majority threshold ensures single-agent faults or compromised models cannot trigger unauthorized blocks.
   - Enforces a **fail-safe quorum**: if fewer than 2 agents are online, consensus safely defaults to non-blocking `FAIL_SAFE` mode.

2. **Hierarchical Threat & Attack-Family Classification:**
   - Binary consensus detects malicious intent.
   - A dedicated 5-class Random Forest model identifies specific attack families: **Normal**, **Denial of Service (DoS)**, **Surveillance / Probe**, **Remote to Local (R2L)**, and **User to Root (U2R)**.

3. **Virtual Mitigation Engine:**
   - In-memory IP/source blocklist that drops recurring traffic from malicious sources before running model inference.
   - Thread-safe reset and unblock capabilities with full audit trails.

4. **Automated Traffic Replay:**
   - Background worker for streaming traffic events at configurable batch sizes (5–50 records) and intervals (0.02s–2.0s).
   - Filter by traffic category (`mixed`, `normal`, `malicious`).

5. **Challenge Mode (Byzantine Fault Injection):**
   - Inject adversarial perturbations:
     - *Single-Agent Malicious Flip:* Verifies consensus resilience against single-agent false positives.
     - *Single-Agent Benign Flip:* Demonstrates protection against single-agent evasion.
     - *Correlated Multi-Agent Attack:* Observes consensus breach dynamics under multi-agent compromise.
     - *Agent Outage:* Demonstrates degraded quorum behavior.

6. **SQLite Incident Repository:**
   - Persistent ACID storage using Python's built-in `sqlite3` with Write-Ahead Logging (WAL mode) and immediate synchronization.
   - Filterable by attack family, verdict, date range, and pagination.

7. **Production React Dashboard:**
   - Dual light/dark themes.
   - Real-time KPIs, interactive consensus breakdown, logical topology canvas, confusion matrix explorer, and CSV export.

---

## Verified Machine Learning Metrics

All models were evaluated strictly on the official held-out **NSL-KDD `KDDTest+`** split (22,544 total samples: 9,711 Normal, 12,833 Malicious) using the fitted preprocessor without data leakage:

| Model / Ensemble | Accuracy | Precision | Recall | F1-Score | False Positive Rate | True Neg (TN) | False Pos (FP) | False Neg (FN) | True Pos (TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Agent 1 — Model A** | 76.39% | 96.79% | 60.54% | 74.49% | 2.66% | 9,453 | 258 | 5,064 | 7,769 |
| **Agent 2 — Model B** | 77.06% | 96.82% | 61.73% | 75.39% | 2.68% | 9,451 | 260 | 4,911 | 7,922 |
| **Agent 3 — Model C** | 76.17% | 96.61% | 60.25% | 74.22% | 2.79% | 9,440 | 271 | 5,101 | 7,732 |
| **3-Agent Consensus** | **76.34%** | **96.73%** | **60.47%** | **74.42%** | **2.70%** | **9,449** | **262** | **5,073** | **7,760** |

- **Agent Disagreement Rate:** 2.09% (472 of 22,544 records experienced a split 2–1 vote).
- **Consensus Latency:** ~0.00003 ms per sample.

---

## Project Limitations & Simulation Scope

1. **NSL-KDD Zero-Day Distribution:** The official `KDDTest+` benchmark intentionally introduces 17 novel zero-day attack variants that do not exist in `KDDTrain+`. This explains why recall on the test set is ~60.5% while precision remains exceptionally high at ~96.7% with an ultra-low 2.70% false alarm rate.
2. **Consensus Role:** Multi-agent majority voting is engineered for **fault tolerance, Byzantine stability, and operational safety** (ensuring single-node failure never triggers illegitimate blocking), rather than artificial accuracy inflation over standalone models.
3. **Simulation Boundary:** AegisSOC operates as a single-process simulation using synthetic source identifiers. It evaluates network packet feature vectors without altering host kernel routing tables or OS-level packet filters (`iptables`/`pf`).

---

## Getting Started

### Prerequisites
- Python 3.10+ (tested on Python 3.10 – 3.13)
- Node.js 18+ and npm
- Git

### 1. Clone the Repository
```bash
git clone https://github.com/ar7205/autonomous-cyber-defense.git
cd autonomous-cyber-defense
```

### 2. Dataset Setup
Download the standard NSL-KDD dataset files from the [Canadian Institute for Cybersecurity (UNB)](https://www.unb.ca/cic/datasets/nsl.html) or academic mirrors and place them in `backend/data/`:
- `backend/data/KDDTrain+.txt`
- `backend/data/KDDTest+.txt`

*(Raw `.txt` dataset files are excluded from Git repository tracking in accordance with benchmark distribution best practices).*

### 3. Backend Setup
```bash
# Create and activate virtual environment (optional but recommended)
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/macOS:
source .venv/bin/activate

# Install dependencies
pip install -r backend/requirements.txt

# Run backend test suite
python -m pytest backend/tests -q
```

### 4. Start the Backend API
Run with a single Uvicorn worker to preserve in-memory simulation state:
```bash
python -m uvicorn backend.src.api:app --host 127.0.0.1 --port 8000 --workers 1
```
- API Documentation (Swagger): [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- API Health Check: [http://127.0.0.1:8000/api/health](http://127.0.0.1:8000/api/health)

### 5. Frontend Setup
In a separate terminal:
```bash
cd frontend

# Copy environment template
cp .env.example .env

# Install dependencies
npm install

# Build for production
npm run build

# Start local development server
npm run dev
```
Open [http://127.0.0.1:5173](http://127.0.0.1:5173) in your browser to access the AegisSOC dashboard.

---

## Running Verification

Execute the evaluation scripts to independently verify metric reproductions:
```bash
# Evaluate standalone models
python -m backend.src.evaluate

# Evaluate 3-agent consensus
python -m backend.src.ensemble_eval
```

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

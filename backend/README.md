# Autonomous Distributed Cyber Defense Using Multi-Agent AI

A lightweight, single-process multi-agent cybersecurity simulation implementing NSL-KDD threat classification, strict 2-of-3 consensus voting, in-memory virtual mitigation, and a FastAPI REST interface.

---

## Architecture Overview

```text
                     +---------------------------------------+
                     |         NSL-KDD Traffic Record        |
                     |         + Synthetic Source ID         |
                     +-------------------+-------------------+
                                         |
                                         v
                         +-------------------------------+
                         |   Pre-Mitigation Filter       |
                         | (In-Memory Virtual Blocklist) |
                         +---------------+---------------+
                                         |
                       [Not Blocked]     |     [Already Blocked]
                             +-----------+-----------+
                             |                       |
                             v                       v
               +---------------------------+    +------------------+
               |  Feature Preprocessor     |    |  Traffic Dropped |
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
               |      Consensus Engine     |
               | (Strict 2-of-3 Threshold) |
               +-------------+-------------+
                             |
            [Threat >= 2]    |    [Normal / Fail-Safe]
                    +--------+--------+
                    |                 |
                    v                 v
     +--------------------------+  +--------------------------+
     | Virtual Mitigation Engine|  |     Traffic Permitted    |
     | (Update Blocklist & Log) |  +--------------------------+
     +--------------------------+
```

---

## Directory Layout
```text
backend/
├── data/
│   ├── KDDTrain+.txt              # Official training split (125,973 records, 43 cols)
│   └── KDDTest+.txt               # Official held-out test split (22,544 records, 42 cols)
├── models/
│   ├── metadata.json              # Training configuration and subsample seeds
│   ├── model_a.joblib             # Agent 1 Random Forest classifier
│   ├── model_b.joblib             # Agent 2 Random Forest classifier
│   ├── model_c.joblib             # Agent 3 Random Forest classifier
│   └── preprocessor.joblib        # Fitted ColumnTransformer pipeline
├── reports/
│   ├── dataset_validation.json    # Validation statistics, null counts, distributions
│   ├── model_evaluation.json      # Test metrics (Acc, Prec, Rec, F1, FPR, Latency, CM)
│   ├── ensemble_evaluation.json   # Single models vs. 3-agent consensus comparison
│   └── mitigation_audit_log.json  # Chronological virtual mitigation audit trail
├── src/
│   ├── __init__.py
│   ├── dataset.py                 # NSL-KDD loading, binary labeling, and validation
│   ├── preprocessing.py           # ColumnTransformer pipeline and stratified splitting
│   ├── train.py                   # Multi-model training and persistence
│   ├── evaluate.py                # Standalone test set evaluation
│   ├── predict.py                 # ThreatDetectionEngine reusable interface
│   ├── agents.py                  # SecurityAgent objects with availability states
│   ├── consensus.py               # Strict 2-of-3 configured-agent voting engine
│   ├── mitigation.py              # In-memory virtual blocklist and audit logging
│   ├── simulation.py              # End-to-end SimulationController
│   ├── ensemble_eval.py           # Single-agent vs. majority voting evaluation
│   └── api.py                     # Phase 3 FastAPI REST backend
├── tests/
│   ├── __init__.py
│   ├── conftest.py                # Pytest path configuration
│   ├── test_dataset.py            # Dataset loading and labeling tests
│   ├── test_preprocessing.py      # Preprocessor and leakage prevention tests
│   ├── test_predict.py            # Engine, model loading, and inference tests
│   ├── test_phase2.py             # Agents, consensus, failure, mitigation, simulation
│   └── test_api.py                # FastAPI REST endpoint tests
├── requirements.txt               # Python dependencies
└── README.md
```

---

## FastAPI Backend Guide (Phase 3)

### 1. Start the Server (PowerShell)
Run with a single Uvicorn worker bound to `127.0.0.1:8000` (required to preserve in-memory simulation state across requests):
```powershell
python -m uvicorn backend.src.api:app --host 127.0.0.1 --port 8000 --workers 1
```

### 2. Interactive API Documentation
- **Swagger UI**: `http://127.0.0.1:8000/docs`
- **OpenAPI Schema**: `http://127.0.0.1:8000/openapi.json`

### 3. API Workflow Examples (PowerShell)
- **Check System Health & Agents**:
  ```powershell
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/health"
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/agents"
  ```
- **Select Traffic Samples** (`mixed`, `normal`, or `malicious`):
  ```powershell
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/traffic/samples?category=mixed&limit=6"
  ```
- **Analyze a Traffic Sample**:
  ```powershell
  Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/analyze" -ContentType "application/json" -Body '{"sample_id": "sample-00000", "source_id": "sim-source-001"}'
  ```
- **Toggle an Agent Offline / Online**:
  ```powershell
  Invoke-RestMethod -Method Patch -Uri "http://127.0.0.1:8000/api/agents/agent_1/status" -ContentType "application/json" -Body '{"is_online": false}'
  ```
- **Inspect and Reset the Virtual Blocklist**:
  ```powershell
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/mitigation/blocked"
  Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8000/api/mitigation/reset"
  ```
- **View Evaluation Metrics & Audit Logs**:
  ```powershell
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/metrics"
  Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/logs?limit=20"
  ```

---

## Automated Tests
```powershell
pytest -v
```

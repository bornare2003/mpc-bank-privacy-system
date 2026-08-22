# MPC Bank Privacy System
**Dissertation Prototype — Prasad Ashok (C5049979)**

Mitigating Insider Threats in Financial Sectors through the Development and Use of Privacy-Enhancing Technologies

---

## Project structure

```
mpc_bank_project/
├── Programs/Source/
│   ├── balance_check.mpc       ← MPC Query 1 (MP-SPDZ)
│   ├── loan_eligibility.mpc    ← MPC Query 2 (MP-SPDZ)
│   └── bank_protocol.mpc       ← Full protocol (MP-SPDZ)
├── dashboard/
│   ├── app.py                  ← Streamlit dashboard
│   └── mpc_simulator.py        ← Python MPC simulation layer
├── baseline/
│   └── baseline_sql.py         ← Non-private SQL comparison
├── tests/
│   └── test_protocol.py        ← Unit tests (16 tests)
├── results/                    ← Auto-generated benchmark outputs
└── MP-SPDZ/                    ← Cloned MPC framework
```

---

## Setup (one time only)

```bash
# 1. Create and activate Python environment
python3 -m venv venv
source venv/bin/activate

# 2. Install dependencies
pip install streamlit plotly pandas pytest

# 3. Clone and build MP-SPDZ (takes 10-15 mins)
git clone https://github.com/data61/MP-SPDZ.git
cd MP-SPDZ
make -j4 tldr
make -j4 semi-party.x
cd ..
```

---

## Running the project

### Run unit tests
```bash
source venv/bin/activate
python3 -m pytest tests/ -v
# Expected: 16 tests passed
```

### Run the dashboard
```bash
source venv/bin/activate
streamlit run dashboard/app.py
# Opens at http://localhost:8501
```

### Run the non-private baseline
```bash
source venv/bin/activate
python3 baseline/baseline_sql.py
```

### Run MPC queries in terminal (MP-SPDZ)
```bash
cd MP-SPDZ

# Copy protocol files
cp ../Programs/Source/*.mpc Programs/Source/

# Query 1: Balance check
./compile.py balance_check
Scripts/semi.sh balance_check
# Enter: 7500 (party 0), 5000 (party 1)
# Expected output: Balance meets threshold = 1

# Query 2: Loan eligibility
./compile.py loan_eligibility
Scripts/semi.sh loan_eligibility
# Enter: 45000, 10000 (party 0), 700 (party 1)
# Expected output: Loan eligible = 1

# Full protocol
./compile.py bank_protocol
Scripts/semi.sh bank_protocol
# Enter: 7500, 5000, 45000, 10000, 700
```

---

## Dissertation mapping

| Component | Dissertation objective |
|---|---|
| `balance_check.mpc` + `loan_eligibility.mpc` | Objective 3 — prototype executing 2 query types |
| `bank_protocol.mpc` | Objective 2 — formally specified protocol |
| `dashboard/` | Objective 4 — evaluation and demonstration |
| `baseline/` | Objective 4 — benchmarking vs non-private baseline |
| `tests/` | Objective 3 — documented test cases |
| Threat Mitigation page | Objective 1 — threat model coverage |

---

## Adversary model

- **Type:** Semi-honest (honest-but-curious)
- **Parties:** 2 bank servers
- **Field:** Integers mod 2^61 − 1 (Mersenne prime)
- **Scheme:** Additive secret sharing
- **Security property:** A single corrupted server learns nothing about
  customer inputs beyond the revealed boolean output.
## Dashboard Screenshots

### Overview
![Overview](screenshots/01_overview.png)

### Secret Sharing — Interactive Demo
![Secret Sharing Demo](screenshots/02_secret_sharing.png)

### Query 1 — Private Balance Check
![Balance Check](screenshots/03_balance_check.png)

### Query 2 — Private Loan Eligibility
![Loan Eligibility](screenshots/04_loan_eligibility.png)

### Benchmark Comparison — MPC vs Non-Private SQL
![Benchmark Comparison](screenshots/05_benchmark.png)

### Threat Mitigation Analysis
![Threat Mitigation](screenshots/06_threat_mitigation.png)
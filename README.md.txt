# Energy Secure EH-IoT Framework Simulation

This repository contains the reproducible Python simulation code for the research paper:

**"Preventing Energy Depletion Attacks In Energy Harvesting Sensor Cloud Platforms"**

## 📄 Overview

This project implements a discrete-event simulation (using `SimPy`) to evaluate a novel security framework for Energy Harvesting IoT (EH-IoT) environments. The framework is designed to mitigate **Energy Depletion Attacks (EDAs)**, where adversaries aim to exhaust the limited energy reserves of sensor nodes.

The simulation compares two deployment modes:
1.  **Control Mode (Baseline):** Represents a standard EH-IoT setup with minimal security, vulnerable to resource exhaustion.
2.  **Optimized Secure Mode (Proposed):** Implements the proposed framework, featuring:
    * **Dynamic Admission Control:** Checks net-energy impact before processing requests.
    * **Rate Limiting:** Mitigates Flooding attacks.
    * **Anomaly Detection:** Identifies Stealth and behavioral anomalies using sliding window profiling.

## 🛡️ Attack Models Simulated

The code simulates a hostile environment with four distinct attack scenarios:
* **Flooding Attacks:** High-frequency requests designed to overwhelm the rate limiter.
* **Spoofing Attacks:** High-cost requests masquerading as legitimate users.
* **Jamming Attacks:** Physical layer interference increasing energy consumption.
* **Stealth Attacks:** Low-rate, sophisticated attacks designed to bypass static thresholds (testing the Anomaly Detection module).

## 🚀 Getting Started

### Prerequisites
The simulation requires Python 3.x and the following libraries:
* `simpy`
* `pandas`
* `numpy`

### Installation
1.  Clone the repository:
    ```bash
    git clone [https://github.com/YOUR_USERNAME/Secure-EH-IoT-Framework.git](https://github.com/YOUR_USERNAME/Secure-EH-IoT-Framework.git)
    cd Secure-EH-IoT-Framework
    ```

2.  Install dependencies:
    ```bash
    pip install pandas numpy simpy
    ```

### Running the Simulation
To reproduce the batch analysis and generate the summary reports:

```bash
python simulation.py
# Network Intrusion Detector

A machine learning-based network intrusion detection prototype that classifies network connection records, identifies unusual traffic patterns, and presents alerts through an interactive Streamlit dashboard.

> **Project status:** Research prototype. This project analyzes prepared connection records from NSL-KDD. It does not capture live network traffic and is not intended for production network security.

## Overview

Network intrusion detection involves identifying suspicious activity within network traffic. This project explores a machine learning approach using the NSL-KDD benchmark dataset.

It combines supervised classification with anomaly detection to identify known attack categories and unusual connections that the classifier considers normal.

## Features

- **Attack classification:** Classifies connections as Normal, DoS, Probe, R2L (remote-to-local), or U2R (user-to-root).
- **Anomaly detection:** Uses an Isolation Forest to flag unusual connections classified as Normal by the main model.
- **Risk scoring:** Assigns an attack score to classified attack alerts.
- **Feature explanations:** Highlights input features that most influenced an attack prediction.
- **Interactive dashboard:** Explore predictions, adjust the alert threshold, and replay sample records.
- **CSV support:** Upload connection records and export prediction results.

## Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| Machine learning | Scikit-learn |
| Classification | Random Forest |
| Anomaly detection | Isolation Forest |
| Data processing | Pandas, NumPy |
| Model persistence | Joblib |
| Dashboard | Streamlit |

## System Architecture

```text
        NSL-KDD Dataset
                |
                v
       Data Preprocessing
                |
                v
        Random Forest
                |
         Attack Risk Score
                |
          +-----+-----+
          |           |
       Attack       Normal
          |           |
          v           v
    Attack Label   Isolation Forest
          |           |
          |       +---+---+
          |       |       |
          |    Unusual  Normal
          |       |       |
          +-------+-------+
                  |
                  v
          Streamlit Dashboard
                  |
          Alerts and Explanations
```

## How It Works

### 1. Data preprocessing

The model uses 41 network connection features from the NSL-KDD dataset. Categorical features are encoded, while numerical features are passed through the preprocessing pipeline.

### 2. Supervised classification

A Random Forest classifier with 150 trees predicts the connection category.

The attack score is calculated as:

`1 - P(Normal)`

If the score reaches the selected threshold, the connection is assigned its most likely attack category.

### 3. Anomaly detection

Connections classified as Normal are passed through an Isolation Forest trained on normal traffic.

Connections that differ significantly from the learned normal patterns are flagged as **Unusual**.

### 4. Feature explanations

For attack alerts, individual features are replaced with typical normal values. The changes in the model's attack score are used to identify influential features.

These explanations indicate model influence, not proof of malicious activity.

## Evaluation Results

The model was evaluated on the NSL-KDD KDDTest+ dataset containing 22,544 connections.

| Metric | Threshold 0.5 | Threshold 0.2 (Default) |
|---|---:|---:|
| Attacks caught | 68.4% | 77.6% |
| False alarms | 3.1% | 4.5% |
| DoS recall | 80% | 87% |
| Probe recall | 71% | 92% |
| R2L recall | 1% | 14% |
| U2R recall | 9% | 45% |

**Evaluation notes:**

- False alarms represent normal connections flagged as an attack or as Unusual.
- Recall measures the proportion of connections from each attack category that were detected.
- The default threshold of 0.2 was selected by comparing test-set results. Consequently, the reported performance may be optimistic.
- At the default threshold, the anomaly detector raised 58 Unusual alerts. Of these, 43 were actual attacks that the classifier had labelled Normal, while 15 were normal connections.

### Known Performance Limitations

R2L detection remains a significant weakness. Approximately three quarters of R2L test connections are missed. Additionally, 686 of the 2,885 R2L test connections belong to attack types absent from the training data.

These results highlight the challenges of detecting less-represented and previously unseen attack patterns.

## Installation and Usage

### Prerequisites

- Python 3.10 or later
- pip

### 1. Clone the repository

```bash
git clone https://github.com/jbd-09/intrusion-detector.git
cd intrusion-detector
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Train the model

```bash
python detect.py
```

This trains the model, evaluates it, and saves the trained model as `model.joblib`.

### 4. Launch the dashboard

```bash
streamlit run app.py
```

The dashboard opens in your browser.

### 5. Upload connection records

Upload a CSV file containing the 41 NSL-KDD feature columns with a header row to analyze connection records.

The dashboard also supports replaying sample test records.

## Project Structure

```text
intrusion-detector/
├── app.py
├── detect.py
├── requirements.txt
├── README.md
├── data/
│   ├── KDDTrain+.txt
│   └── KDDTest+.txt
└── notes/
    └── model.md
```

## Limitations

- NSL-KDD is derived from older simulated network traffic associated with the 1998 DARPA evaluation.
- The model works on prepared connection records rather than raw packets.
- Live traffic analysis would require a feature extraction tool such as Zeek.
- R2L and U2R attack detection remains challenging.
- The threshold was selected using test-set comparisons, so the reported results are not an unbiased final estimate.
- Feature explanations show model influence and should not be interpreted as causal explanations.

## Future Improvements

- Select the alert threshold using a held-out validation split of the training data.
- Evaluate the model on newer datasets such as CIC-IDS2017.
- Investigate improvements in R2L and U2R detection.
- Integrate live network feature extraction using Zeek.
- Explore more advanced model explanation techniques.

## Dataset and Reference

This project uses the NSL-KDD dataset, an improved version of KDD Cup 99 with redundant records removed.

Dataset source: [NSL-KDD Repository](https://github.com/defcom17/NSL_KDD)

**Research reference:**

Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009). *A detailed analysis of the KDD CUP 99 data set.* IEEE Symposium on Computational Intelligence for Security and Defense Applications.

---

**Disclaimer:** This project is developed for educational and research purposes. It is not a production-ready intrusion detection or prevention system.

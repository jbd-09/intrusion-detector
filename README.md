Network Intrusion Detector

Network Intrusion Detector classifies network connection records as normal or as one of four attack types. It raises alerts with a risk score and shows which features led to each alert. It includes a Streamlit dashboard and is trained on the NSL-KDD benchmark dataset.

This is a research prototype. It works on prepared connection records, not live network traffic, and it should not be used to protect a real network.

Features
Classifies each connection as Normal, DoS, Probe, R2L (remote-to-local), or U2R (user-to-root)
Flags "Unusual" traffic that the classifier calls normal but that differs strongly from typical normal traffic
Gives each attack alert a risk score from 0 to 1 and a suggested next step
Explains each attack alert by showing the features that most influenced the decision
Dashboard with an adjustable alert threshold, a replay of sample test traffic, CSV upload (41 NSL-KDD columns with a header row), and CSV export
Quick start
bash
pip install -r requirements.txt
python detect.py      # trains the model, prints test results, saves model.joblib
streamlit run app.py  # opens the dashboard

Run detect.py first. If model.joblib is missing, the dashboard trains a model when it starts, which delays the first load. Training took about 20 seconds on a single CPU core in testing.

Results

Evaluated on the NSL-KDD test set (KDDTest+, 22,544 connections).

Threshold	Attacks caught	False alarms	DoS recall	Probe recall	R2L recall	U2R recall
0.5	68.4%	3.1%	80%	71%	1%	9%
0.2 (default)	77.6%	4.5%	87%	92%	14%	45%

"False alarms" is the share of normal connections that were flagged as an attack or as Unusual. "Recall" is the share of each attack type that was detected.

The default threshold of 0.2 was chosen by comparing these test results, so the scores are somewhat optimistic. Choosing the threshold on held-out training data would give a fairer estimate.

At the default threshold, the Unusual check raised 58 alerts on the test set. Of these, 43 were connections the classifier had labelled Normal but that were attacks, and 15 were normal connections.

How it works
Each connection has 41 features, such as duration, bytes sent, protocol, and error rates.
A Random Forest with 150 trees estimates the probability of each class.
If the attack risk (1 minus the probability of Normal) reaches the threshold, the connection is labelled with the most likely attack type.
Connections labelled Normal are checked by an Isolation Forest trained on normal traffic. Connections that are far outside normal are labelled Unusual.
For each attack alert, features are swapped one at a time for their typical normal values. The features whose swap lowers the attack score the most are shown as the explanation.
Limitations
The data is based on simulated network traffic from 1998 (DARPA). It does not reflect current networks or attacks.
The model reads prepared connection records, not raw packets. Live use would need a tool such as Zeek to produce these features.
Most R2L attacks are missed. About three quarters are classified as Normal, and 686 of the 2,885 R2L test connections use attack types that do not appear in training.
Explanations show which features influenced the model. They do not prove why a connection is malicious.
Project layout
app.py             Streamlit dashboard
detect.py          Training, evaluation, and explanation code
requirements.txt   Python dependencies
data/              NSL-KDD training and test files
notes/model.md     Model details, results, and common questions
Roadmap
Build features from live traffic, for example with Zeek
Train on newer data such as CIC-IDS2017
Choose the alert threshold on a validation split of the training data
Data and citation

NSL-KDD is an improved version of the KDD Cup 99 dataset, with redundant records removed. Source: https://github.com/defcom17/NSL_KDD

If you use this dataset, please cite:

Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009). A detailed analysis of the KDD CUP 99 data set. IEEE Symposium on Computational Intelligence for Security and Defense Applications.
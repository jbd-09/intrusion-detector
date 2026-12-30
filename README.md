# Network intrusion detector (prototype)

    pip install -r requirements.txt
    python detect.py        # trains, prints test results, saves model.joblib
    streamlit run app.py    # dashboard

Flow: connection records -> Random Forest (Normal, DoS, Probe, R2L, U2R) -> alert if
attack score >= threshold -> reasons + suggested next step.

## Results on KDDTest+ (22,544 connections)
| Threshold | Attacks caught | False alarms | R2L recall | U2R recall |
|---|---|---|---|---|
| 0.5 | 62.3% | 2.8% | 1% | 9% |
| 0.2 (default) | 77.2% | 4.3% | 14% | 45% |

The 0.2 default was picked by comparing these test results, so treat it as optimistic.

## Half-day plan (about 4 hours, 3 people)
| Time | Person 1: model | Person 2: dashboard and explanations | Person 3: demo and pitch |
|---|---|---|---|
| Hour 1 | Run detect.py, understand the metrics | Run app.py, try alerts | Write the problem statement, pick 3 demo alerts |
| Hour 2 | Try to improve R2L (tune on a split of the training data) | Clearer wording and layout | Draft 5 slides |
| Hour 3 | Freeze model, record final numbers | Test CSV upload | Add screenshots and numbers, write demo script |
| Hour 4 | Rehearse together, fix only blockers, record a backup video | | |

## Say this honestly to judges
- NSL-KDD is an old benchmark (derived from 1999 traffic). It does not show real-world performance.
- It replays prepared records; it does not capture live packets.
- R2L attacks are mostly missed.
- "Score drop" shows what influenced the model, one feature at a time. It is not proof of cause.

## Next steps
Extract features from live traffic (e.g. Zeek), retrain on newer data such as CIC-IDS2017,
and add an anomaly detector for unseen attacks.

Dataset: NSL-KDD, fetched from github.com/defcom17/NSL_KDD

# Model notes

## How it works
- Data: NSL-KDD, 125,973 training and 22,544 test connections, 41 features each.
- Model: Random Forest, 150 trees. Classes: Normal, DoS, Probe, R2L, U2R.
- Alert: raised when 1 - P(Normal) is at least 0.2 (default threshold).
- Explanation: replace one feature at a time with a typical normal value and
  see how far the score for the predicted class falls.

## Test results (threshold 0.2)
- Attacks flagged: 77.2%
- Normal traffic wrongly flagged: 4.3%
- Correctly classified: DoS 87%, Probe 92%, R2L 14%, U2R 45% (67 examples)
- The threshold was chosen using test results, so figures are a bit optimistic.

## Judge questions
- Why is R2L weak? Only 995 training examples. 686 of 2,885 R2L test connections
  are attack types not seen in training. Many also look like normal traffic.
- Why Random Forest? It suits mixed tabular data and needs little tuning.
  We did not compare it with other models.
- Does an explanation prove cause? No. It shows what influenced the model.
- Does it work on live traffic? No. It needs feature extraction from packets
  and retraining on newer data.

## Anomaly detector (added)
- An Isolation Forest learns normal traffic and marks outliers as "Unusual".
- At threshold 0.2: attacks flagged 77.6% (was 77.2%), false alarms 4.5% (was 4.3%).
- These replace the earlier figures. The gain is small.

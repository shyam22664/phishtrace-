# Evaluation results

- Samples: **18**
- Correct: **18**
- Accuracy: **100.0%**

## Confusion matrix

Rows are the human label; columns are the PhishTrace verdict.

| Actual \ Predicted | legitimate | suspicious | phishing |
|---|---|---:|---:|
| legitimate | 4 | 0 | 0 |
| suspicious | 0 | 4 | 0 |
| phishing | 0 | 0 | 10 |

## Per-class metrics

| Class | Support | Precision | Recall |
|---|---:|---:|---:|
| legitimate | 4 | 1.00 | 1.00 |
| suspicious | 4 | 1.00 | 1.00 |
| phishing | 10 | 1.00 | 1.00 |

## Misclassified samples

No samples were misclassified.

## Method

Samples are generated deterministically by `samples/generate_samples.py`.
Labels are fixed before scoring and were not edited to hide a miss.
A miss is fixed by improving a rule, or documented here as a known limitation.

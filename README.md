# CloudTrail anomaly detection

[По-русски](README_RU.md) · [Data & checksums](data/README.md) · [Experiment outputs](reference/)

Can an Isolation Forest flag more suspicious API calls than simple volume and error limits? On 24,087 held-out AWS CloudTrail records, it detected **437 more attack events** at the cost of **179 additional false alarms**. This offline Python study measures event detection, not incident prevention.

## Test results

| Detector | Precision | Recall | F1 | False positive rate | Missed | False alarms |
|:--|--:|--:|--:|--:|--:|--:|
| Threshold rules | 34.55% | 75.24% | 0.4735 | 17.14% | 640 | 3,685 |
| Isolation Forest, default | 20.84% | 97.52% | 0.3435 | 44.53% | 64 | 9,574 |
| **Isolation Forest, tuned** | **38.14%** | **92.15%** | **0.5395** | **17.97%** | **203** | **3,864** |

Raising the model threshold cut false alarms by 59.6% relative to the default, but missed 139 additional attack events. Only 2,382 of 6,246 alerts matched attack labels. Review is necessary before taking action.

![Score distributions for benign and attack records, with the selected threshold](reference/anomaly_scores.png)

[Confusion matrix](reference/confusion_matrix.png) · [Recall by scenario](reference/attack_detection.csv) · [Alert categories](reference/alert_summary.csv)

## Reproduce the experiment

Use Python 3.12. Download [three ZIP archives](data/README.md) into data/ first. Run from the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
.\.venv\Scripts\python.exe verify.py
```

On Linux/macOS, create the environment with python3 and replace the Windows interpreter path with .venv/bin/python. No AWS account is required. Console output and review messages are in Russian. The verifier checks five aggregate tables against the archived experiment; timings are excluded.

## How it works

1. [Inspect](src/analyze_dataset.py) and [check](src/check_data_integrity.py) 44,798 records from the [Ariel Cyber dataset](https://github.com/ArielCyber/cloud_log_sampling). Keep the original file boundaries.
2. [Build features](src/feature_extraction.py) for each event using the same actor’s previous 15 minutes, including the current event. Count events, distinct operations, errors, S3 and IAM calls, and distinct request sources. Add UTC hour, read-only and error flags. A tenth administrative count is constant in training and used only for alert review.
3. [Fit](src/train_model.py) one global Isolation Forest (200 trees, seed 42) on 16,495 benign events. On 4,216 labeled validation events, maximize F1 over distinct scores from 501 quantile levels. Flag an event when `-decision_function(x) > 0.110019` (rounded).
4. [Benchmark](src/rule_based_detection.py) against rules calibrated on the same validation split: at least 555 calls **or** 10 errors in the window. The separate S3 rule was disabled by selection. Evaluate once on the test split without retuning.
5. [Categorize](src/generate_recommendations.py) flagged events with deterministic review suggestions. This step does not change predictions.

## Limits

The splits share no event IDs but overlap in calendar time. Repeated IDs within splits were retained. Windows overlap, and most attack records are bulk S3 operations. The detector caught only 5 of 17 AnonymousS3Calls records. A chronological evaluation on another workload and alert grouping by actor are next steps.

Local results/ contains identifiers, predictions and a fitted model. Keep it private. Only aggregate outputs are included in reference/.

Natalia Sidorova · [@nasidorova](https://github.com/nasidorova) · NUST MISIS, 2026

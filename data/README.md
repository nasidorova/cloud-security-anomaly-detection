# Cloud Log Sampling Dataset · Данные

Download the three archives from [Ariel Cyber Innovation Center](https://github.com/ArielCyber/cloud_log_sampling).
Скачайте три архива по ссылке выше и положите их в эту папку **без распаковки**.
Keep the ZIPs intact, directly beside this README. No AWS credentials are needed.

| Original path | Local file | Role | Events | Attack events |
|---|---|---|---:|---:|
| TrainOn/base_a.zip | base_a.zip | Fit | 16,495 | 0 |
| TrainOn/train_labeled_a.zip | train_labeled_a.zip | Calibrate | 4,216 | 541 |
| TestOn/labeled_cloudtrail_a.zip | labeled_cloudtrail_a.zip | Test | 24,087 | 2,585 |

Each ZIP contains a JSON object with a Records array. The study treats should_sample as the binary attack label and attack_name as the scenario. Neither is a model input. These labels are specific to this corpus. Use the original provider’s terms for the data.

SHA-256 of the archives used here / Контрольные суммы исходных архивов:

```text
01cf810464b0818d4fb2c42b468eeac26192c8a339e73200cbc27d7346f52f64  base_a.zip
d5dce3dbdb61ffb935e16cb4728aaca933daa42201a672dfad7387fd168f6eb0  labeled_cloudtrail_a.zip
09694486a5336f6771b8062e9fe269779bb91ec100214ba5f40b31f5c49b8183  train_labeled_a.zip
```

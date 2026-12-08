# 🛡️ Sentinel - Security Detection Pipeline



Sentinel is a cybersecurity project that detects suspicious activity in Windows event logs using Python, Sigma rules and Zircolite.

I started this project to get more hands-on experience with security monitoring and log analysis, and to better understand how detection systems work.

After testing Sentinel on public datasets, I decided to scan my own Windows laptop and unexpectedly discovered 9 high severity alerts related to anonymous network logons. This led me to investigate the activity further and that is how Sentinel can also be used for personal security analysis.



## Dashboard



![Sentinel Dashboard](docs/dashboard.png)



### Detection Rules



![Detection Rules](docs/detection_rules.png)



### Detected Events



![Detected Events](docs/events.png)


## Results



I first tested Sentinel with a small synthetic dataset and a recorded Windows event log. After validating my three custom rules, I tested the pipeline on a larger collection of publicly available EVTX logs using Zircolite's existing rules.



| Metric | Result |

|---|---:|

| Detection matches | 1,544 |

| Matched rule titles | 388 |

| Computer identifiers | 23 |

| Custom rules | 3 |

| Automated tests | 6 |



### Severity Breakdown



| Severity | Matches |

|---|---:|

| 🔴 Critical | 20 |

| 🟠 High | 525 |

| 🟡 Medium | 718 |

| 🔵 Low | 276 |

| ⚪ Informational | 5 |



These numbers represent detection matches, not confirmed attacks.



## What Sentinel Can Do



- Analyse Windows EVTX and JSONL logs

- Detect security events using Sigma rules

- Generate JSON alerts

- Convert detection results into CSV reports

- Visualize results in an HTML dashboard

- Classify detections by severity

- Validate detection outputs with automated tests

- Work completely offline after setup



## How It Works



```mermaid

flowchart LR

&#x20;   A[Event Logs] --> B[Zircolite]

&#x20;   C[Sigma Rules] --> B

&#x20;   B --> D[JSON Alerts]

&#x20;   D --> E[Python]

&#x20;   E --> F[CSV Report]

&#x20;   F --> G[Dashboard]

```



## Tech Stack



- Python

- Zircolite

- Sigma

- SQLite

- HTML \& CSS

- PowerShell

- Git



## Custom Detection Rules



As part of the project, I created three custom Sigma rules to understand how Windows security events can be translated into detection logic.



| Rule | Event ID | Severity |

|---|---:|---|

| User Account Creation | 4720 | Low |

| Administrators Group Membership Change | 4732 | Medium |

| Failed Windows Logon | 4625 | Low |



For broader testing, I also used Zircolite's precompiled Windows rule collection.



## Project Structure



```text

Sentinel/

├── datasets/

├── rules/

│   ├── account.yml

│   ├── admin.yml

│   └── logon.yml

├── scripts/

│   ├── run.py

│   ├── report.py

│   └── dashboard.py

├── results/

├── tests/

│   └── test_sentinel.py

├── docs/

├── tools/

├── .gitignore

└── README.md

```



## Getting Started



### Requirements



- Windows

- Python 3.12

- Git

- Zircolite 4.10.2



### 1. Set up the environment



```powershell

python -m venv .venv

.\.venv\\Scripts\\Activate.ps1

```



No additional Python packages are required.



### 2. Download Zircolite



Download the Windows release from the [Zircolite repository](https://github.com/wagga40/Zircolite/releases) and extract it into `tools/zircolite/`.



### 3. Download the datasets



```powershell

git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git tools/evtx-samples

```



Create the `datasets/real/` directory and copy `Network_Service_Guest_added_to_admins_4732.evtx` from the downloaded Persistence folder into it as `groups.evtx`.



### 4. Run custom detections



```powershell

python scripts/run.py datasets/sample.jsonl rules/account.yml



python scripts/run.py datasets/sample.jsonl rules/logon.yml



python scripts/run.py datasets/real/groups.evtx rules/admin.yml

```



### 5. Run a larger security scan



```powershell

cd tools/zircolite



.\\Zircolite.exe -e ../evtx-samples -r rules/rules_windows_merged.json -o ../../results/full_alerts.json -P --working-db disk



cd ../..

```



### 6. Generate the report and dashboard



```powershell

python scripts/report.py

python scripts/dashboard.py

start results/dashboard.html

```



### 7. Run tests



After generating the detection outputs and reports:



```powershell

python -m unittest discover -s tests -v

```



## Limitations



Sentinel is a learning project, not a complete SIEM solution. It currently supports offline analysis and uses synthetic and recorded laboratory logs for testing.



Multiple rules can match the same event and legitimate activity can also trigger detections. Detection accuracy has not been measured on production data...



## Resources



- [Zircolite](https://github.com/wagga40/Zircolite)

- [SigmaHQ](https://github.com/SigmaHQ/sigma)

- [EVTX Attack Samples](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES)



The extended detection rules and recorded datasets come from the open-source projects listed above.



## Author



**Muslima Shamsiddinova**



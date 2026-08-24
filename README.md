# PhishGuard

**PhishGuard** is a Java-based, rule-driven phishing URL risk detector. It analyzes a URL using multiple indicators and assigns a risk score to classify it as **LOW, MEDIUM, or HIGH risk**.

## Features

* URL format validation
* HTTP/HTTPS detection
* Domain extraction
* IP address detection
* Invalid IP address detection
* Suspicious domain keyword detection
* Suspicious characters and URL patterns
* URL length analysis
* `@` symbol detection
* Subdomain analysis
* Suspicious TLD detection
* Digit-heavy domain detection
* Risk-score calculation
* Warning-based analysis report
* Built-in test cases

## How It Works

PhishGuard takes a URL as input and analyzes different parts of it.

```text
User enters URL
       ↓
URL validation
       ↓
Domain extraction
       ↓
Multiple security checks
       ↓
Risk score calculation
       ↓
LOW / MEDIUM / HIGH
       ↓
PhishGuard report
```

Each suspicious indicator contributes to the overall risk score.

### Risk Levels

| Score | Risk Level | Meaning                            |
| ----- | ---------- | ---------------------------------- |
| 0–3   | LOW        | Few suspicious indicators          |
| 4–7   | MEDIUM     | Some suspicious indicators         |
| 8+    | HIGH       | Several strong phishing indicators |

## Detection Checks

### HTTPS

URLs using HTTP receive a higher risk score because they do not use encrypted HTTPS communication.

### Suspicious Domain

PhishGuard checks for indicators such as:

* `login`
* `verify`
* `secure`
* `bank`
* Unusually long domains
* Hyphens

### IP Address

The program detects URLs that use an IP address instead of a domain name. It also checks whether an apparent IPv4 address is actually valid.

### Suspicious Characters

The detector checks for:

* `@`
* `%`
* `_`
* Consecutive dots (`..`)

### Subdomains

An unusually large number of subdomains increases the risk score.

### Suspicious TLDs

The program checks for potentially suspicious top-level domains such as:

```text
.xyz
.top
.click
.work
.zip
.tk
.ml
.ga
.cf
```

### Digit-Heavy Domains

Domains containing an unusually large number of digits receive additional risk points.

## Example

Input:

```text
https://secure-login.com/account%20verify
```

Possible indicators include:

```text
Hyphen found in domain
Encoded character detected
Suspicious word 'login' found in domain
Suspicious word 'secure' found in domain
```

The combined indicators produce a risk score and corresponding risk level.

## Technologies Used

* **Java**
* `Scanner`
* `ArrayList`
* String manipulation
* Loops and conditional statements
* Exception handling
* Modular methods

## Project Structure

```text
PhishGuard/
│
├── PhishGuard.java
└── README.md
```

## Limitations

PhishGuard is a **rule-based risk detector**. It does not connect to a live phishing database and cannot guarantee that a URL is malicious or safe.

A legitimate website can sometimes contain characteristics that look suspicious, while a sophisticated phishing website may avoid the rules used by the program.

## Future Scope

Possible improvements include:

* Integration with real-time threat intelligence APIs
* Machine-learning-based URL classification
* WHOIS/domain-age analysis
* Redirect-chain analysis
* DNS-based checks
* Graphical user interface
* Browser extension integration
* Larger phishing URL datasets for testing

## Author

**Arnav Piyush**

Built as a Java cybersecurity project to explore URL analysis, rule-based detection, and risk scoring.

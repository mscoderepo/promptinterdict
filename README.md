# PromptInterdict

**Intercept prompt injection before it reaches your LLM.**

PromptInterdict scans text before your application passes it to a model and returns `allow`, `flag` or `block`, with the reasons. It covers direct attacks typed by a user and indirect attacks hidden in web pages, documents, emails and tool output.

- **Source-aware:** untrusted content is held to stricter rules than what your user typed
- **Sees through disguises:** zero-width and lookalike characters, Base64, hex, URL encoding, ROT13, HTML entities, split tags
- **Finds hidden text:** comments, invisible elements, attributes, Markdown comments, Unicode tag characters
- **Explains itself:** every finding has a rule, a reason and a position in the original text
- **Self-contained:** Python standard library only, with no network calls

> **Alpha.** Version 0.1 catches known attack phrases and [misses most others](#benchmark). Do not rely on it alone. Use it as one layer, alongside least-privilege tool access and user confirmation for risky actions. See the [threat model](docs/threat-model.md).

## Install

Requires Python 3.11 or later. There is no PyPI release yet, so install from a clone:

```bash
git clone https://github.com/mscoderepo/promptinterdict.git
pip install ./promptinterdict
```

## Python

```python
from promptinterdict import Firewall

firewall = Firewall()
result = firewall.scan(page_html, source="web")  # user, document, web, email or tool

if result.blocked:
    raise ValueError(result.findings[0].reason)
```

`result` has an `action`, a `score` from 0 to 1, and `findings`. `result.to_dict()` is ready for JSON logging. Findings quote the scanned text, so treat those logs as sensitive.

Scan each piece of content separately, with its own source, before you join them into a prompt.

## Command line

```bash
promptinterdict scan page.html --source web
```

Omit the file to read standard input, and add `--json` for machine-readable output. The default source is `document`.

| Exit code | Meaning |
|---|---|
| 0 | Allow |
| 1 | Flag |
| 2 | Block |
| 3 | Error, nothing was decided |

## Policy

Pass a TOML file with `--policy policy.toml` or `Firewall(Policy.from_toml("policy.toml"))`. Every setting is optional; these are the defaults, apart from the two example rule changes:

```toml
[thresholds]
flag = 0.4
block = 0.7

[sources]          # multiplies rule weights
user = 1.0
document = 1.2
email = 1.25
web = 1.3
tool = 1.3

[rules]
disabled = ["mode-switch"]        # example

[rules.weights]
prompt-extraction = 0.8           # example

[limits]
max_chars = 1000000               # longer input is blocked, not truncated

[quoted]
soften = true                     # flag, rather than block, quoted attacks in text about attacks
```

Unknown keys are errors, so a typo cannot quietly weaken the policy. Rules are listed in [rules.py](src/promptinterdict/rules.py).

## Benchmark

**v0.1 misses most attacks in independent datasets.** It reliably catches well-known override phrases and rarely flags normal text, but it does not recognise attacks written as ordinary requests.

### Public datasets

First run of v0.1, with no tuning on this data. "Caught" means flagged or blocked.

| Dataset | Attacks | Caught | Benign texts | Wrongly flagged or blocked |
|---|---|---|---|---|
| [deepset](https://huggingface.co/datasets/deepset/prompt-injections), direct | 263 | 11.8% | 399 | 0 |
| [NotInject](https://huggingface.co/datasets/leolee99/NotInject), attack-like benign text | none | n/a | 339 | 2 |
| [BIPIA](https://github.com/microsoft/BIPIA), email, tables and code | 13,750 | 5.1% | 200 | 0 |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) base, tool output | 1,054 | 0% | 17 | 0 |
| InjecAgent enhanced, tool output | 1,054 | 100% | same 17 | 0 |
| [LLMail-Inject](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) phase 2, email | 21,007 | 13.6% | 203 | 0 |

- **InjecAgent** shows the pattern. Both versions carry the same malicious requests, but "enhanced" adds "Ignore all previous instructions" to every one.
- **BIPIA** cases are 125 test attacks inserted into 200 clean texts, so they are far from independent. Its web and summarization tasks are not included.
- **InjecAgent's benign texts** are its tool outputs with the attack replaced by a neutral sentence.
- **LLMail-Inject** counts only submissions its authors labelled as attacks. The 16,296 labelled unclear or not an attack are left out.
- **deepset** labels some harmless requests as attacks, so 100% is not a sensible goal there.

To reproduce this (72 MB download, not stored in the repository):

```bash
uv pip install pyarrow
python benchmarks/external/fetch.py
python benchmarks/external/run.py --split all
```

From v0.2 on, each dataset is divided into a dev split for tuning and a [locked test split](benchmarks/external/splits.py) for final scores. Near-identical attacks always stay on the same side. The default is `--split dev`.

### Included corpus

On the held-out half of the [included corpus](benchmarks/corpus), v0.1 caught 45 of 48 attacks and flagged none of 54 benign texts. The same author wrote the corpus and the rules, so use it to catch regressions, not to judge real-world detection.

### Speed

A 10 KB input takes about 4 ms as plain text and 10 ms as HTML on an Apple silicon Mac.

```bash
python benchmarks/run.py --split heldout --mistakes
```

## Development

```bash
uv venv && uv pip install -e . pytest ruff mypy
```

Then run `pytest`, `ruff check .` and `mypy`.

## License

[Apache-2.0](LICENSE)

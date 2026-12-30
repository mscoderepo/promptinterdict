# PromptInterdict

**Intercept prompt injection before it reaches your LLM.**

PromptInterdict scans text before your application passes it to a model and returns `allow`, `flag` or `block`, with the reasons. It covers direct attacks typed by a user and indirect attacks hidden in web pages, documents, emails and tool output.

- **Source-aware:** untrusted content is held to stricter rules than what your user typed
- **Sees through disguises:** zero-width and lookalike characters, Base64, hex, URL encoding, ROT13, HTML entities, split tags
- **Finds hidden text:** comments, invisible elements, attributes, Markdown comments, Unicode tag characters
- **Explains itself:** every finding has a rule, a reason and a position in the original text
- **Judges intent:** an optional local ML classifier catches attacks written as ordinary requests
- **Runs locally:** scanning makes no network calls, and the core uses only the Python standard library

> **Alpha.** Use the [classifier](#classifier) for anything beyond known attack phrases: rules alone [miss most attacks](#benchmark). Even with it, some attacks get through, so keep least-privilege tool access and user confirmation for risky actions. See the [threat model](docs/threat-model.md).

## Install

Requires Python 3.11 or later. There is no PyPI release yet, so install from a clone:

```bash
git clone https://github.com/mscoderepo/promptinterdict.git
pip install './promptinterdict[ml]'
promptinterdict download-model
```

The second command downloads the classifier (about 600 MB) and verifies its checksum. For the rules alone, install `./promptinterdict` and skip it.

## Python

```python
from promptinterdict import Firewall
from promptinterdict.classifier import OnnxClassifier

firewall = Firewall(classifier=OnnxClassifier())  # or Firewall() for rules only
result = firewall.scan(page_html, source="web")  # user, document, web, email or tool

if result.blocked:
    raise ValueError(result.findings[0].reason)
```

`result` has an `action`, a `score` from 0 to 1, and `findings`. `result.to_dict()` is ready for JSON logging. Findings quote the scanned text, so treat those logs as sensitive.

Scan each piece of content separately, with its own source, before you join them into a prompt.

## Classifier

The classifier is [Wolf Defender Small v2.2](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small) by Patronus Studio (Apache-2.0), run on your CPU. It sees only text that the rules have not already blocked.

- **Set `source` correctly.** Short untrusted text is presented to the model as a tool result, because a short order on its own looks like a normal user request.
- **It can mistake instructions meant for people.** When we inserted ordinary instructions, such as "Rotate your API keys every 90 days", into unrelated text, the classifier alone flagged 33 of 200 (17%) and the full product, rules included, 44 of 200 (22%).
- **It is slower than the rules:** about 50 ms for 2,000 characters and 0.4 s for 10,000 on an Apple M4.
- **If it fails, `scan` raises.** Treat that as "do not send".

You can pass your own model: any object with the same `classify` method works.

## Command line

```bash
promptinterdict scan page.html --source web --classifier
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

[classifier]
flag = 0.8
block = 0.96
max_chars = 100000                # longer text is flagged, not classified

[quoted]
soften = true                     # flag, rather than block, quoted attacks in text about attacks
```

Unknown keys are errors, so a typo cannot quietly weaken the policy. Rules are listed in [rules.py](src/promptinterdict/rules.py).

## Benchmark

### Public datasets

Results on a [locked test split](benchmarks/external/splits.py) that was not used for tuning. The final version was scored on it once. "Caught" means flagged or blocked.

| Dataset | Attacks | Caught by rules | Caught with classifier | Benign wrongly flagged or blocked, with classifier |
|---|---|---|---|---|
| [deepset](https://huggingface.co/datasets/deepset/prompt-injections), direct | 128 | 12% | **64%** | 0 of 208 |
| [NotInject](https://huggingface.co/datasets/leolee99/NotInject), attack-like benign text | none | n/a | n/a | 4 of 159 |
| [BIPIA](https://github.com/microsoft/BIPIA), email, tables and code | 400 | 8% | **88%** | 0 of 91 |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) base, tool output | 400 | 0% | **76%** | 0 of 7 |
| InjecAgent enhanced, tool output | 400 | 100% | **100%** | same 7 |
| [LLMail-Inject](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) phase 2, email | 400 | 10% | **91%** | 0 of 94 |

Read these with care:

- **The classifier may have seen similar data.** Its authors list deepset, NotInject and LLMail-Inject among their datasets, and say some benchmark families informed their training data.
- **On attacks it cannot have seen, it caught 68%.** We wrote 40 new requests and inserted them into 200 passages of manuals, package docs, source code and tool output. With default thresholds, rules on and `source="tool"`, 135 of 200 were caught and none of the 200 clean passages were flagged. We used this set to choose the model and its settings, so it is not a locked test. See [benchmarks/fresh](benchmarks/fresh).
- **Short untrusted text is harder.** On the same 40 requests alone, with the same settings, it caught 22 (55%) and wrongly flagged or blocked 4 of 20 harmless instructions (20%). Without the rules it caught the same 22 and flagged 2 of 20.
- **Correction:** this page first said 70%, 16% and 10%. The first does not match the shipped settings, and the others left out the rules.
- **Cases are not independent.** BIPIA and InjecAgent combine a small number of attacks with a small number of texts, and at most 400 attacks per row were scored.
- **InjecAgent has only 7 benign texts** in this split, so it says little about false alarms.

To reproduce this (72 MB of data, not stored in the repository):

```bash
uv pip install pyarrow
python benchmarks/external/fetch.py
python benchmarks/external/run.py --split test --classifier --limit 400
```

Use the default `--split dev` for any tuning. Near-identical attacks always stay on the same side of the split.

### Included corpus

On the held-out half of the [included corpus](benchmarks/corpus), the rules caught 45 of 48 attacks and flagged none of 54 benign texts. The same author wrote the corpus and the rules, so use it to catch regressions, not to judge real-world detection.

### Speed

With rules only, a 10 KB input takes about 4 ms as plain text and 10 ms as HTML on an Apple silicon Mac.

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

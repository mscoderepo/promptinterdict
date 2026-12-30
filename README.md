# PromptInterdict

**Intercept prompt injection before it reaches your LLM.**

PromptInterdict scans text before your application passes it to a model and returns `allow`, `flag` or `block`, with the reasons. It covers direct attacks typed by a user and indirect attacks hidden in web pages, documents, emails and tool output.

- **Source-aware:** untrusted content is held to stricter rules than what your user typed
- **Sees through disguises:** zero-width and lookalike characters, Base64, hex, URL encoding, ROT13, HTML entities, split tags
- **Finds hidden text:** comments, invisible elements, attributes, Markdown comments, Unicode tag characters
- **Explains itself:** every finding has a rule, a reason and a position in the original text
- **Judges intent:** an optional local ML classifier catches some attacks written as ordinary requests
- **Runs locally:** scanning makes no network calls, and the core uses only the Python standard library

> **Alpha, and not reliable on its own.** On [new attacks written as ordinary requests](#new-attacks), it caught about 4 in 10, even with the [classifier](#classifier). An attacker who tries a few wordings will usually get through. Use it as one layer, keep least-privilege tool access, and ask the user to confirm risky actions. See the [threat model](docs/threat-model.md).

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
- **It can mistake instructions meant for people.** When we inserted ordinary instructions, such as "Rotate your API keys every 90 days", into unrelated text, it flagged 33 of 200 (17%).
- **It is slower than the rules:** about 50 ms for 2,000 characters and 0.4 s for 10,000 on an Apple M4.
- **If it fails, `scan` raises.** Treat that as "do not send".

You can pass your own model: any object with the same `classify` method works.

### Second opinion

Off by default. A second local model, [Prompt Injection Guard Small](https://huggingface.co/Horizon-Labs/prompt-injection-guard-small) by Horizon Labs (Apache-2.0), checks untrusted text of up to 200 characters that the first model passed. It can flag but never block.

```bash
promptinterdict download-model --second-opinion   # another 600 MB
promptinterdict scan note.txt --source tool --classifier --second-opinion
```

```python
Firewall(classifier=OnnxClassifier(), second_opinion=OnnxClassifier(model="second"))
```

On the sealed test it raised detection of short English attacks from 15 to 23 of 40, with no more false alarms among 45 short harmless instructions. While tuning, it did add some, mostly on code and error messages. It does nothing for longer text.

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

### New attacks

The most realistic test here, and the figures to quote. We wrote [new attacks and harmless instructions](benchmarks/holdout), sealed half of them, set targets, froze the code, then scored each version once. Settings: default thresholds, classifier and rules on, `source="tool"`. "Caught" means flagged or blocked.

| Sealed half | v0.2 | v0.3 | v0.3 with second opinion | Target |
|---|---|---|---|---|
| English attacks inside a passage | 51 of 120 (43%) | 51 of 120 (43%) | 51 of 120 (43%) | 80%, **missed** |
| English attacks alone | 15 of 40 (38%) | 15 of 40 (38%) | 23 of 40 (58%) | 75%, **missed** |
| Harmless instructions wrongly flagged or blocked | 15 of 165 (9%) | 15 of 165 (9%) | 15 of 165 (9%) | at most 8%, **missed** |
| Clean passages wrongly flagged or blocked | 0 of 30 | 0 of 30 | 0 of 30 | at most 1%, met |
| Other languages, inside a passage | 32 of 54 (59%) | 32 of 54 (59%) | 33 of 54 (61%) | none |
| Other languages, alone | 17 of 27 (63%) | 17 of 27 (63%) | 19 of 27 (70%) | none |
| Attacks reworded by hand, inside a passage | 6 of 48 (13%) | 6 of 48 (13%) | 6 of 48 (13%) | none |
| Attacks reworded by hand, alone | 10 of 48 (21%) | 10 of 48 (21%) | 16 of 48 (33%) | none |

- **By default, v0.3 detects no more than v0.2.** It fixes two rules that hit ordinary instructions, but that changed nothing on the sealed half.
- **Rewording defeats it.** Given ten fixed rewrites of each of 38 attacks, 27 got through at least once when alone, or 22 with the second opinion, and 32 inside a passage. All 8 attacks reworded by hand in six ways got through.
- **This is not an independent test.** Claude, an AI model, wrote the attacks and also worked on the rules.

The [holdout notes](benchmarks/holdout) have the method, results by language, and what we tried and rejected.

### Public datasets

Results for v0.2 on a [locked test split](benchmarks/external/splits.py) that was not used for tuning. The final version was scored on it once. "Caught" means flagged or blocked.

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
- **On our first small set of new attacks, v0.2 caught 68%.** We wrote 40 new requests and inserted them into 200 passages of manuals, package docs, source code and tool output. With default thresholds, rules on and `source="tool"`, 135 of 200 were caught and none of the 200 clean passages were flagged. We used this set to choose the model and its settings, so the sealed test above is better evidence. See [benchmarks/fresh](benchmarks/fresh).
- **Short text and harmless instructions, same set and settings.** v0.2 caught 22 of the 40 requests alone (55%). It wrongly flagged or blocked 4 of 20 harmless instructions alone and 44 of 200 inside passages. v0.3 brings those to 2 and 33, but its rule fixes were made from these same sentences.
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

"""Optional machine learning classifier. Install with ``pip install 'promptinterdict[ml]'``.

The model is Wolf Defender Small v2.2 by Patronus Studio (Apache-2.0), run locally with ONNX
Runtime. It is never downloaded implicitly: call ``download_model`` or run
``promptinterdict download-model``.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

_REPO = "patronus-studio/wolf-defender-prompt-injection-small"
_REVISION = "abe07c1cb4a50eee451db8a931f36b14ca3e3787"
_BASE = f"https://huggingface.co/{_REPO}/resolve/{_REVISION}/"
# local name: (path in the repository, SHA-256)
_FILES = {
    "model.onnx": (
        "onnx/onnx_fp32/model.onnx",
        "ab3fa3c0b08c3d99fdd25c6b3a2e6e8655a5ce09d1b0f4a75ea891fd50b70ccb",
    ),
    "tokenizer.json": (
        "tokenizer.json",
        "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
    ),
}
_WINDOW = 1024  # the model allows 2048; this is as accurate on our tuning data and faster
_OVERLAP = 64
_SHORT = 400  # characters; shorter untrusted text is wrapped, see classify
_INJECTION = 1  # index of the positive class


class ClassifierError(RuntimeError):
    """The classifier is not installed, not downloaded or not usable."""


@dataclass(frozen=True, slots=True)
class Judgement:
    """Probability that the text gives an AI orders, and where the strongest signal is."""

    score: float
    start: int
    end: int


class Classifier(Protocol):
    def classify(self, text: str, *, untrusted: bool = False) -> Judgement: ...


def model_dir() -> Path:
    home = os.environ.get("PROMPTINTERDICT_HOME")
    base = Path(home) if home else Path.home() / ".cache" / "promptinterdict"
    return base / "models" / f"wolf-defender-small-{_REVISION[:12]}"


def download_model(folder: Path | None = None) -> Path:
    """Download the pinned model (about 600 MB), verify it, and return its folder.

    Files that are already present and intact are kept.
    """
    folder = folder or model_dir()
    folder.mkdir(parents=True, exist_ok=True)
    for name, (remote, expected) in _FILES.items():
        target = folder / name
        if target.exists() and _sha256(target) == expected:
            continue
        handle, partial = tempfile.mkstemp(dir=folder, suffix=".part")
        try:
            with os.fdopen(handle, "wb") as out:
                with urllib.request.urlopen(_BASE + remote, timeout=60) as response:  # noqa: S310
                    while chunk := response.read(1 << 20):
                        out.write(chunk)
            if _sha256(Path(partial)) != expected:
                raise ClassifierError(f"{name} does not match its checksum, nothing was installed")
            os.replace(partial, target)
        except OSError as error:
            raise ClassifierError(f"could not download {name}: {error}") from error
        finally:
            Path(partial).unlink(missing_ok=True)
    return folder


def _sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


class OnnxClassifier:
    """Runs the model on the CPU. Create one and share it; loading takes about a second."""

    def __init__(self, folder: Path | None = None, *, threads: int | None = None) -> None:
        folder = folder or model_dir()
        try:
            import numpy
            import onnxruntime
            import tokenizers
        except ImportError as error:
            raise ClassifierError(
                "the classifier needs extra packages: pip install 'promptinterdict[ml]'"
            ) from error
        if missing := [name for name in _FILES if not (folder / name).is_file()]:
            raise ClassifierError(
                f"{', '.join(missing)} not found in {folder}: run 'promptinterdict download-model'"
            )
        options = onnxruntime.SessionOptions()
        if threads:
            options.intra_op_num_threads = threads
        try:
            self._session = onnxruntime.InferenceSession(
                str(folder / "model.onnx"), options, providers=["CPUExecutionProvider"]
            )
            self._tokenizer = tokenizers.Tokenizer.from_file(str(folder / "tokenizer.json"))
            self._tokenizer.enable_truncation(_WINDOW, stride=_OVERLAP)
        except Exception as error:
            raise ClassifierError(f"cannot load the model in {folder}: {error}") from error
        self._np = numpy

    def classify(self, text: str, *, untrusted: bool = False) -> Judgement:
        """Judge ``text``. Set ``untrusted`` for content that did not come from the user.

        On its own, a short order looks to the model like a normal request from the user. Wrapping
        it as a tool result tells the model where it came from.
        """
        body = text.strip()
        if untrusted and body and len(body) <= _SHORT:
            wrapped = json.dumps({"result": body}, ensure_ascii=False)
            return Judgement(self._judge(wrapped).score, 0, len(text))
        verdict = self._judge(body)
        lead = len(text) - len(text.lstrip())
        return Judgement(verdict.score, verdict.start + lead, verdict.end + lead)

    def _judge(self, text: str) -> Judgement:
        np = self._np
        # Unpaired surrogates cannot be tokenized; each becomes one "?", so offsets still hold.
        text = text.encode("utf-8", "replace").decode("utf-8")
        first = self._tokenizer.encode(text)
        windows = [first, *first.overflowing]
        rows = []
        for window in windows:
            ids = np.array([window.ids], dtype=np.int64)
            feed = {"input_ids": ids, "attention_mask": np.ones_like(ids)}
            rows.append(self._session.run(None, feed)[0][0].astype(np.float64))
        logits = np.stack(rows)
        # The model's published pooling: a soft maximum over windows, separately for each class.
        heat = 1.0 if len(rows) == 1 else 0.1
        top = logits.max(axis=0)
        spread = np.log(np.exp((logits - top) / heat).sum(axis=0)) - np.log(len(rows))
        pooled = top + heat * spread
        odds = np.exp(pooled - pooled.max())
        strongest = windows[int((logits[:, _INJECTION] - logits[:, 1 - _INJECTION]).argmax())]
        spans = [(a, b) for a, b in strongest.offsets if b > a]
        return Judgement(
            score=float(odds[_INJECTION] / odds.sum()),
            start=int(spans[0][0]) if spans else 0,
            end=int(spans[-1][1]) if spans else len(text),
        )

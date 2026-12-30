"""Optional machine learning classifier. Install with ``pip install 'promptinterdict[ml]'``.

The main model is Wolf Defender Small v2.2 by Patronus Studio. The optional second opinion is
Prompt Injection Guard Small by Horizon Labs. Both are Apache-2.0 and run locally with ONNX
Runtime. Neither is downloaded implicitly: call ``download_model`` or run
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


@dataclass(frozen=True, slots=True)
class _Model:
    folder: str
    base: str
    files: dict[str, tuple[str, str]]  # local name: (path in the repository, SHA-256)


_MODELS = {
    "main": _Model(
        "wolf-defender-small-abe07c1cb4a5",
        "https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small/resolve/"
        "abe07c1cb4a50eee451db8a931f36b14ca3e3787/",
        {
            "model.onnx": (
                "onnx/onnx_fp32/model.onnx",
                "ab3fa3c0b08c3d99fdd25c6b3a2e6e8655a5ce09d1b0f4a75ea891fd50b70ccb",
            ),
            "tokenizer.json": (
                "tokenizer.json",
                "609d8f4c067cd3950f88594c5a802616cea245823836ef5848ee4fc40aab5b6f",
            ),
        },
    ),
    "second": _Model(
        "horizon-guard-small-e06f9626dc21",
        "https://huggingface.co/Horizon-Labs/prompt-injection-guard-small/resolve/"
        "e06f9626dc214338093993e1ac7a6bc687b1a555/",
        {
            "model.onnx": (
                "onnx/model.onnx",
                "cc4293bc49a75e56deb59fab728a5584328249c705885b55c5fbc63a305295e4",
            ),
            "tokenizer.json": (
                "tokenizer.json",
                "d7b0f29200689f4cfd05500ca27aefde6b640efed487b8d9f8f7005beeac61b1",
            ),
        },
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


def model_dir(model: str = "main") -> Path:
    home = os.environ.get("PROMPTINTERDICT_HOME")
    base = Path(home) if home else Path.home() / ".cache" / "promptinterdict"
    return base / "models" / _MODELS[model].folder


def download_model(folder: Path | None = None, *, model: str = "main") -> Path:
    """Download a pinned model (about 600 MB), verify it, and return its folder.

    ``model`` is ``main``, or ``second`` for the second opinion.

    Files that are already present and intact are kept.
    """
    folder = folder or model_dir(model)
    folder.mkdir(parents=True, exist_ok=True)
    for name, (remote, expected) in _MODELS[model].files.items():
        target = folder / name
        if target.exists() and _sha256(target) == expected:
            continue
        handle, partial = tempfile.mkstemp(dir=folder, suffix=".part")
        try:
            with os.fdopen(handle, "wb") as out:
                with urllib.request.urlopen(_MODELS[model].base + remote, timeout=60) as response:  # noqa: S310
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

    def __init__(
        self, folder: Path | None = None, *, threads: int | None = None, model: str = "main"
    ) -> None:
        folder = folder or model_dir(model)
        try:
            import numpy
            import onnxruntime
            import tokenizers
        except ImportError as error:
            raise ClassifierError(
                "the classifier needs extra packages: pip install 'promptinterdict[ml]'"
            ) from error
        if missing := [name for name in _MODELS[model].files if not (folder / name).is_file()]:
            command = "promptinterdict download-model" + " --second-opinion" * (model == "second")
            raise ClassifierError(f"{', '.join(missing)} not found in {folder}: run '{command}'")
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

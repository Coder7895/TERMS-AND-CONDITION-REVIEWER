"""Pure-Python TF-IDF + L2-Regularized Multinomial Logistic Regression clause risk classifier."""

from __future__ import annotations

import json
import math
import random
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


DEFAULT_MODEL_PATH = Path(__file__).resolve().parent / "model_weights.json"
TOKEN_RE = re.compile(r"[a-z0-9]+(?:'[a-z]+)?")


@lru_cache(maxsize=4096)
def _stem(word: str) -> str:
    """Lightweight suffix normalizer so 'selling'/'sells'/'sold' or 'arbitrate'/'arbitration' share stems."""
    if len(word) <= 4:
        return word
    for suffix in ("ations", "ation", "ments", "ment", "ingly", "ables", "able", "ings", "ing", "ies", "ied", "ers", "ed", "ly", "es", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            return word[: -len(suffix)]
    return word


STOP_WORDS = {
    "the", "a", "an", "and", "or", "of", "to", "in", "for", "on", "at", "by",
    "with", "from", "as", "is", "are", "be", "been", "being", "may", "can",
    "shall", "will", "would", "such", "that", "this", "these", "those", "any",
    "all", "your", "you", "our", "we", "us", "their", "they", "them", "its",
    "it", "into", "under", "upon", "about", "through", "over", "even", "when",
    "who", "whom", "which", "where", "while", "if", "than", "other", "have",
    "has", "had", "also", "only", "more", "most",
}


def tokenize(text: str) -> List[str]:
    """Extract informative stems and bigrams, preserving negations ('not', 'never', 'no', 'without')."""
    raw_words = TOKEN_RE.findall(text.lower())
    words = [_stem(w) for w in raw_words if w not in STOP_WORDS or w in {"not", "never", "no", "without"}]
    tokens = list(words)
    for i in range(len(words) - 1):
        tokens.append(f"{words[i]}_{words[i + 1]}")
    return tokens


class ClauseRiskModel:
    """Trained TF-IDF + Softmax linear classifier for legal/privacy sentences."""

    def __init__(
        self,
        labels: List[str],
        vocab: Dict[str, int],
        idf: List[float],
        weights: List[List[float]],
        biases: List[float],
        metrics: Optional[dict] = None,
    ) -> None:
        self.labels = labels
        self.vocab = vocab
        self.idf = idf
        self.weights = weights  # shape: [num_classes][num_features]
        self.biases = biases
        self.metrics = metrics or {}

    def _featurize(self, text: str) -> Dict[int, float]:
        counts = Counter(tokenize(text))
        total = sum(counts.values()) or 1
        vec: Dict[int, float] = {}
        norm_sq = 0.0
        for tok, cnt in counts.items():
            idx = self.vocab.get(tok)
            if idx is not None:
                val = (1.0 + math.log(cnt)) * (self.idf[idx] / math.log(1 + total + 1))
                vec[idx] = val
                norm_sq += val * val
        if norm_sq > 0:
            inv_norm = 1.0 / math.sqrt(norm_sq)
            for idx in vec:
                vec[idx] *= inv_norm
        return vec

    def predict_proba(self, text: str) -> Dict[str, float]:
        vec = self._featurize(text)
        logits: List[float] = []
        for c_idx in range(len(self.labels)):
            w_row = self.weights[c_idx]
            z = self.biases[c_idx]
            for f_idx, f_val in vec.items():
                z += w_row[f_idx] * f_val
            logits.append(z)
        max_z = max(logits)
        exps = [math.exp(z - max_z) for z in logits]
        denom = sum(exps) or 1.0
        return {label: exps[i] / denom for i, label in enumerate(self.labels)}

    def predict(self, text: str) -> Tuple[str, float, Dict[str, float]]:
        probs = self.predict_proba(text)
        best_label = max(probs, key=lambda k: probs[k])
        return best_label, probs[best_label], probs

    def save(self, path: Path = DEFAULT_MODEL_PATH) -> None:
        payload = {
            "labels": self.labels,
            "vocab": self.vocab,
            "idf": self.idf,
            "weights": self.weights,
            "biases": self.biases,
            "metrics": self.metrics,
        }
        Path(path).write_text(json.dumps(payload), encoding="utf-8")

    @classmethod
    def load(cls, path: Path = DEFAULT_MODEL_PATH) -> "ClauseRiskModel":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            labels=data["labels"],
            vocab=data["vocab"],
            idf=data["idf"],
            weights=data["weights"],
            biases=data["biases"],
            metrics=data.get("metrics", {}),
        )


def train_clause_model(
    dataset: Sequence[Tuple[str, str]],
    epochs: int = 120,
    lr: float = 0.45,
    l2: float = 0.004,
    seed: int = 42,
) -> ClauseRiskModel:
    """Train a TF-IDF + Softmax regression classifier on labeled (clause, label) pairs."""
    rng = random.Random(seed)
    labels = sorted({lbl for _, lbl in dataset})
    label_to_idx = {lbl: i for i, lbl in enumerate(labels)}

    # Build vocabulary & smoothed IDF
    doc_freq: Counter[str] = Counter()
    tokenized_docs: List[List[str]] = []
    for text, _ in dataset:
        toks = tokenize(text)
        tokenized_docs.append(toks)
        doc_freq.update(set(toks))

    # Keep tokens appearing >= 2 times across documents so 1-off words don't overfit
    sorted_terms = [t for t, df in doc_freq.most_common(4000) if df >= 2]
    if not sorted_terms:
        sorted_terms = [t for t, _ in doc_freq.most_common(2000)]
    vocab = {term: i for i, term in enumerate(sorted_terms)}
    n_docs = len(dataset)
    idf = [math.log((1.0 + n_docs) / (1.0 + doc_freq[t])) + 1.0 for t in sorted_terms]

    num_classes = len(labels)
    num_features = len(vocab)
    weights = [[0.0] * num_features for _ in range(num_classes)]
    biases = [0.0] * num_classes

    model = ClauseRiskModel(labels, vocab, idf, weights, biases)

    # Precompute sparse normalized TF-IDF feature vectors
    features: List[Tuple[Dict[int, float], int]] = []
    for (text, lbl) in dataset:
        features.append((model._featurize(text), label_to_idx[lbl]))

    indices = list(range(len(features)))
    for epoch in range(epochs):
        rng.shuffle(indices)
        step_lr = lr / (1.0 + 0.015 * epoch)
        for idx in indices:
            vec, y_true = features[idx]
            logits = []
            for c in range(num_classes):
                z = biases[c]
                w_row = weights[c]
                for f_i, f_v in vec.items():
                    z += w_row[f_i] * f_v
                logits.append(z)
            max_z = max(logits)
            exps = [math.exp(z - max_z) for z in logits]
            denom = sum(exps)
            probs = [e / denom for e in exps]

            for c in range(num_classes):
                err = probs[c] - (1.0 if c == y_true else 0.0)
                biases[c] -= step_lr * err
                w_row = weights[c]
                for f_i, f_v in vec.items():
                    w_row[f_i] -= step_lr * (err * f_v + l2 * w_row[f_i])

    return model


def cross_validate(dataset: Sequence[Tuple[str, str]], k_folds: int = 5) -> dict:
    """Run stratified-style k-fold cross-validation and return accuracy & per-class F1."""
    rng = random.Random(123)
    by_label: Dict[str, List[Tuple[str, str]]] = {}
    for item in dataset:
        by_label.setdefault(item[1], []).append(item)

    folds: List[List[Tuple[str, str]]] = [[] for _ in range(k_folds)]
    for items in by_label.values():
        shuffled = list(items)
        rng.shuffle(shuffled)
        for i, item in enumerate(shuffled):
            folds[i % k_folds].append(item)

    total = 0
    correct = 0
    confusion: Dict[str, Counter[str]] = {}

    for fold_idx in range(k_folds):
        val_set = folds[fold_idx]
        train_set = [x for i, f in enumerate(folds) if i != fold_idx for x in f]
        model = train_clause_model(train_set, epochs=120, lr=0.45, l2=0.004, seed=42 + fold_idx)
        for text, y_true in val_set:
            y_pred, _, _ = model.predict(text)
            total += 1
            if y_pred == y_true:
                correct += 1
            confusion.setdefault(y_true, Counter())[y_pred] += 1

    per_class = {}
    for lbl in sorted(by_label):
        tp = confusion.get(lbl, Counter()).get(lbl, 0)
        fp = sum(c.get(lbl, 0) for k, c in confusion.items() if k != lbl)
        fn = sum(v for k, v in confusion.get(lbl, Counter()).items() if k != lbl)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        per_class[lbl] = {
            "precision": round(prec, 3),
            "recall": round(rec, 3),
            "f1": round(f1, 3),
        }

    return {
        "k_folds": k_folds,
        "samples": total,
        "cv_accuracy": round(correct / total, 4) if total else 0.0,
        "per_class": per_class,
    }

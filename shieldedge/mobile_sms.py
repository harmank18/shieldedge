"""
SMS model scoring without scikit-learn, from the files written by models/export_sms_mobile.py.

This is the reference for the Android port: every step is plain arithmetic on the exported vocabulary
and weights, and tests/test_mobile_sms.py checks that it gives the same probabilities as the trained
scikit-learn pipeline. Steps:
  1. text -> preprocess_text (masking, lower-case, character filter) exactly as in training
  2. word TF-IDF: tokens = token_pattern, n-grams 1..2, tf -> 1 + log(tf), x idf, L2-normalised
  3. char_wb TF-IDF: each whitespace-separated word padded with spaces, n-grams 2..5, same weighting
  4. for each of the 5 calibrated folds: decision = x . w + b; p = 1 / (1 + exp(a * decision + b_cal))
  5. probability = mean over folds (scikit-learn CalibratedClassifierCV)
"""
import json
import math
import os
import re
from collections import Counter

import numpy as np

from shieldedge.sms_detector import clean_text, preprocess_text, unlookalike


class MobileSMSModel:
    def __init__(self, model_dir: str):
        self.meta = json.load(open(os.path.join(model_dir, "meta.json")))
        vocab = json.load(open(os.path.join(model_dir, "vocab.json"), encoding="utf-8"))
        self.word, self.char = vocab["word"], vocab["char"]
        n = self.meta["n_word"] + self.meta["n_char"]
        self.coef = np.fromfile(os.path.join(model_dir, "coef.f32"), dtype="<f4").reshape(len(self.meta["folds"]), n)
        self.token_re = re.compile(self.meta["token_pattern"])

    @staticmethod
    def _tfidf(counts: Counter, vocab: dict, offset: int) -> dict:
        feats = {}
        for term, tf in counts.items():
            hit = vocab.get(term)
            if hit:
                feats[offset + hit[0]] = (1.0 + math.log(tf)) * hit[1]
        norm = math.sqrt(sum(v * v for v in feats.values())) or 1.0
        return {k: v / norm for k, v in feats.items()}

    def _word_grams(self, doc: str) -> Counter:
        tokens = self.token_re.findall(doc.lower())
        lo, hi = self.meta["word_ngram"]
        grams = Counter()
        for n in range(lo, hi + 1):
            for i in range(len(tokens) - n + 1):
                grams[" ".join(tokens[i:i + n])] += 1
        return grams

    def _char_grams(self, doc: str) -> Counter:
        lo, hi = self.meta["char_ngram"]
        grams = Counter()
        for w in re.sub(r"\s\s+", " ", doc.lower()).split():
            w = " " + w + " "
            for n in range(lo, hi + 1):
                offset = 0
                grams[w[offset:offset + n]] += 1
                while offset + n < len(w):
                    offset += 1
                    grams[w[offset:offset + n]] += 1
                if offset == 0:  # word shorter than n
                    break
        return grams

    def probability(self, text: str) -> float:
        """Scam probability for raw SMS text (same input as SMSDetector.predict)."""
        doc = preprocess_text(unlookalike(clean_text(text)), self.meta["mask_links"])
        x = self._tfidf(self._word_grams(doc), self.word, 0)
        x.update(self._tfidf(self._char_grams(doc), self.char, self.meta["n_word"]))
        idx = np.fromiter(x.keys(), dtype=np.int64, count=len(x))
        val = np.fromiter(x.values(), dtype=np.float64, count=len(x))
        probs = []
        for w, f in zip(self.coef, self.meta["folds"]):
            d = float(np.dot(w[idx].astype(np.float64), val)) + f["intercept"]
            probs.append(1.0 / (1.0 + math.exp(f["a"] * d + f["b"])))
        return sum(probs) / len(probs)

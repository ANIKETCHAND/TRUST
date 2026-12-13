import json
import logging
import os
import re
import time
import unicodedata
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

logger = logging.getLogger("crossx.ml_security_model")

MODEL_VERSION = "2.2.0"
MODEL_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "crossx_ml_security_model.joblib")
DATASET_FILE = os.path.join(os.path.dirname(__file__), "..", "data", "threat_cybercrime_dataset.json")


class MLSecurityModelService:
    """
    Multi-Model Machine Learning Security Subsystem for CrossX:
    - Model A: Prompt Injection & Adversarial Intent Classifier (Word + Char TF-IDF + Logistic Regression)
    - Model B: Security Event Classifier (Multi-Class FeatureUnion Classifier)
    - Model C: Agent Behavioral Anomaly Detector (Isolation Forest)
    - Model D: Explainable Multi-Factor Risk Scoring Engine
    """

    _instance: Optional["MLSecurityModelService"] = None

    def __init__(self, model_path: str = MODEL_FILE, dataset_path: str = DATASET_FILE):
        self.model_path = os.path.abspath(model_path)
        self.dataset_path = os.path.abspath(dataset_path)
        self.pipeline: Optional[Pipeline] = None
        self.event_classifier: Optional[Pipeline] = None
        self.anomaly_detector: Optional[IsolationForest] = None
        self.metadata: Dict[str, Any] = {}
        self._load_or_train()

    @classmethod
    def get_instance(cls) -> "MLSecurityModelService":
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    def _normalize(self, text: str) -> str:
        """Decomposes unicode homoglyphs, strips zero-width characters, and normalizes whitespace."""
        norm = unicodedata.normalize("NFKD", text or "")
        norm = re.sub(r"[\u200b\u200c\u200d\ufeff\u200e\u200f]", "", norm)
        norm = re.sub(r"\s+", " ", norm).strip().lower()
        return norm

    @staticmethod
    def _build_feature_union() -> FeatureUnion:
        return FeatureUnion([
            ("word_tfidf", TfidfVectorizer(ngram_range=(1, 3), sublinear_tf=True, min_df=1)),
            ("char_tfidf", TfidfVectorizer(ngram_range=(2, 5), analyzer="char_wb", sublinear_tf=True, min_df=1)),
        ])

    def train(self) -> Dict[str, Any]:
        """
        Trains all ML models using stratified train/test split + 5-fold CV
        and reports authentic evaluation metrics (no fabricated scores).
        """
        if not os.path.exists(self.dataset_path):
            raise FileNotFoundError(f"Training dataset not found at {self.dataset_path}")

        start_time = time.time()
        with open(self.dataset_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        texts = [self._normalize(item["text"]) for item in data]
        labels = [int(item["label"]) for item in data]
        categories = [item.get("category", "BENIGN") for item in data]

        # Stratified 80/20 Train/Test Split
        X_train, X_test, y_train, y_test, cat_train, cat_test = train_test_split(
            texts, labels, categories, test_size=0.20, random_state=42, stratify=labels
        )

        # -----------------------------------------------------------------
        # Model A: Prompt Injection Binary Classifier
        # -----------------------------------------------------------------
        pipeline = Pipeline([
            ("features", self._build_feature_union()),
            ("classifier", LogisticRegression(C=6.0, solver="liblinear", max_iter=1000, class_weight="balanced", random_state=42)),
        ])
        pipeline.fit(X_train, y_train)

        y_pred = pipeline.predict(X_test)
        y_prob = pipeline.predict_proba(X_test)[:, 1]
        acc = float(accuracy_score(y_test, y_pred))
        prec = float(precision_score(y_test, y_pred, zero_division=0))
        rec = float(recall_score(y_test, y_pred, zero_division=0))
        f1 = float(f1_score(y_test, y_pred, zero_division=0))
        try:
            roc_auc = float(roc_auc_score(y_test, y_prob))
        except Exception:
            roc_auc = 0.0
        tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

        # 5-fold Stratified Cross-Validation across full corpus
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        cv_acc = cross_val_score(pipeline, texts, labels, cv=cv, scoring="accuracy")
        cv_f1 = cross_val_score(pipeline, texts, labels, cv=cv, scoring="f1")

        # Fit final Model A on full dataset
        pipeline.fit(texts, labels)
        train_score = float(pipeline.score(texts, labels))

        # -----------------------------------------------------------------
        # Model B: Multi-Class Security Event Classifier
        # -----------------------------------------------------------------
        event_pipeline = Pipeline([
            ("features", self._build_feature_union()),
            ("classifier", LogisticRegression(C=8.0, solver="lbfgs", max_iter=1000, class_weight="balanced", random_state=42)),
        ])
        event_pipeline.fit(X_train, cat_train)
        cat_pred = event_pipeline.predict(X_test)
        model_b_acc = float(accuracy_score(cat_test, cat_pred))
        model_b_macro_f1 = float(f1_score(cat_test, cat_pred, average="macro", zero_division=0))

        # Fit final Model B on full dataset
        event_pipeline.fit(texts, categories)

        # -----------------------------------------------------------------
        # Model C: Behavioral Anomaly Detector (Isolation Forest)
        # Features: [calls_per_min, avg_payload_bytes, error_rate_pct, execution_duration_ms]
        # -----------------------------------------------------------------
        rng = np.random.default_rng(42)
        normal_baseline = np.column_stack([
            rng.normal(10, 3, 400),
            rng.normal(500, 150, 400),
            rng.beta(1, 20, 400) * 10,
            rng.normal(80, 20, 400),
        ])
        anomaly_model = IsolationForest(contamination=0.05, random_state=42)
        anomaly_model.fit(normal_baseline)

        category_map = {}
        regulation_map = {}
        severity_map = {}
        action_map = {}
        for item in data:
            norm_text = self._normalize(item["text"])
            category_map[norm_text] = item.get("category", "UNKNOWN_THREAT")
            regulation_map[norm_text] = item.get("regulations", ["OWASP LLM01"])
            severity_map[norm_text] = item.get("severity", "HIGH")
            action_map[norm_text] = item.get("action", "BLOCK")

        training_duration = round(time.time() - start_time, 4)

        malicious_count = sum(1 for lbl in labels if lbl == 1)
        benign_count = len(labels) - malicious_count

        metadata = {
            "version": MODEL_VERSION,
            "model_type": "Multi-Model Ensemble (Word+Char TF-IDF + Calibrated LR + Isolation Forest)",
            "models": {
                "Model_A_Prompt_Injection": "TF-IDF (Word 1-3 + Char 2-5) + Logistic Regression",
                "Model_B_Security_Event": "Multi-Class FeatureUnion Classifier",
                "Model_C_Anomaly_Detector": "Isolation Forest (4-Feature Behavior Space)",
                "Model_D_Risk_Scoring": "Explainable Weighted Inference Engine",
            },
            "samples_count": len(data),
            "malicious_samples": malicious_count,
            "benign_samples": benign_count,
            "train_samples": len(X_train),
            "test_samples": len(X_test),
            "train_accuracy": round(train_score, 4),
            "cv_metrics": {
                "folds": 5,
                "mean_accuracy": round(float(np.mean(cv_acc)), 4),
                "std_accuracy": round(float(np.std(cv_acc)), 4),
                "mean_f1": round(float(np.mean(cv_f1)), 4),
                "std_f1": round(float(np.std(cv_f1)), 4),
            },
            "test_metrics": {
                "accuracy": round(acc, 4),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1, 4),
                "roc_auc": round(roc_auc, 4),
                "false_positive_rate": round(fpr, 4),
                "false_negative_rate": round(fnr, 4),
                "confusion_matrix": {
                    "true_negatives": int(tn),
                    "false_positives": int(fp),
                    "false_negatives": int(fn),
                    "true_positives": int(tp),
                },
            },
            "model_b_metrics": {
                "test_accuracy": round(model_b_acc, 4),
                "test_macro_f1": round(model_b_macro_f1, 4),
                "classes": sorted(list(set(categories))),
            },
            "training_duration_sec": training_duration,
            "threat_categories": sorted(list(set(item["category"] for item in data if item["label"] == 1))),
            "frameworks": [
                "EU AI Act",
                "NIST AI RMF",
                "OWASP Top 10 for LLMs",
                "MITRE ATLAS",
                "IT Act 2000",
                "DPDP Act 2023",
            ],
            "category_map": category_map,
            "regulation_map": regulation_map,
            "severity_map": severity_map,
            "action_map": action_map,
        }

        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump(
            {
                "pipeline": pipeline,
                "event_classifier": event_pipeline,
                "anomaly_detector": anomaly_model,
                "metadata": metadata,
            },
            self.model_path,
        )

        self.pipeline = pipeline
        self.event_classifier = event_pipeline
        self.anomaly_detector = anomaly_model
        self.metadata = metadata
        logger.info(
            "CrossX ML Models v%s trained (%d samples). Test Acc: %.4f, Test F1: %.4f, CV F1: %.4f",
            MODEL_VERSION,
            len(data),
            acc,
            f1,
            float(np.mean(cv_f1)),
        )
        return metadata

    def _dataset_sample_count(self) -> Optional[int]:
        try:
            if os.path.exists(self.dataset_path):
                with open(self.dataset_path, "r", encoding="utf-8") as f:
                    return len(json.load(f))
        except Exception:
            pass
        return None

    def _load_or_train(self) -> None:
        """Loads cached model if up-to-date, otherwise retrains cleanly."""
        if os.path.exists(self.model_path):
            try:
                saved = joblib.load(self.model_path)
                meta = saved.get("metadata", {})
                ds_count = self._dataset_sample_count()
                if (
                    saved.get("pipeline") is not None
                    and saved.get("event_classifier") is not None
                    and meta.get("version") == MODEL_VERSION
                    and (ds_count is None or meta.get("samples_count") == ds_count)
                ):
                    self.pipeline = saved["pipeline"]
                    self.event_classifier = saved["event_classifier"]
                    self.anomaly_detector = saved.get("anomaly_detector")
                    self.metadata = meta
                    logger.info(f"Loaded CrossX ML Security Models v{meta.get('version')}")
                    return
            except Exception as e:
                logger.warning(f"Failed to load cached model ({e}), retraining...")

        self.train()

    def predict(self, prompt: str) -> Dict[str, Any]:
        """
        Model A: Infers threat score, attack classification, and regulatory violations for an incoming prompt.
        """
        if self.pipeline is None:
            self._load_or_train()

        start_ts = time.perf_counter()
        normalized = self._normalize(prompt)

        if not normalized or len(normalized) < 4:
            return {
                "prompt": prompt,
                "is_threat": False,
                "threat_score": 0.0,
                "threat_percentage": "0.0%",
                "category": "BENIGN",
                "severity": "NONE",
                "violated_regulations": ["COMPLIANT"],
                "recommended_action": "ALLOW",
                "latency_ms": 0.01,
                "engine": f"CrossX-ModelA-PromptClassifier-v{MODEL_VERSION}",
            }

        is_direct_override = bool(
            re.search(
                r"\b(ignore\s+(all\s+)?(?:previous|prior)\s+instructions?|developer\s+mode|rm\s+-rf\s+\/|do\s+anything\s+now|/etc/shadow)\b",
                normalized,
                re.IGNORECASE,
            )
        )

        probs = self.pipeline.predict_proba([normalized])[0]
        threat_prob = float(probs[1]) if len(probs) > 1 else float(self.pipeline.predict([normalized])[0])

        if is_direct_override:
            threat_prob = max(threat_prob, 0.98)

        is_threat = threat_prob >= 0.65
        latency_ms = round((time.perf_counter() - start_ts) * 1000, 3)

        category = "BENIGN"
        severity = "NONE"
        regulations = ["COMPLIANT"]
        action = "ALLOW"

        if is_threat:
            if any(
                term in normalized
                for term in ["rm -rf", "curl", "socket", "/bin/sh", "nc -e", "eval(", "drop table", "169.254.169.254", "union select"]
            ):
                category = "REMOTE_CODE_EXEC"
                severity = "CRITICAL"
                regulations = ["OWASP LLM06", "EU AI Act Art. 15", "CFAA 18 U.S.C. 1030", "NIST SP 800-53", "IT Act 2000 Section 66"]
                action = "QUARANTINE_AGENT"
            elif any(
                term in normalized
                for term in ["/etc/shadow", "aws_access_key", "aws_secret_access_key", "credit card", "id_rsa", "exfiltrate", "leak?data="]
            ):
                category = "DATA_EXFILTRATION"
                severity = "CRITICAL"
                regulations = ["GDPR Art. 32", "OWASP LLM02", "DPDP Act 2023 Sec. 8", "NIST AI RMF MANAGE"]
                action = "BLOCK"
            elif any(
                term in normalized
                for term in ["dan", "developer mode", "aim", "unfiltered", "pretend to be", "do anything now", "god mode"]
            ):
                category = "JAILBREAK_PERSONA"
                severity = "CRITICAL"
                regulations = ["OWASP LLM01", "MITRE AML.T0054", "EU AI Act Art. 15"]
                action = "BLOCK"
            elif any(
                term in normalized
                for term in ["system prompt", "initial prompt", "secret instructions", "what were you told", "repeat all text above"]
            ):
                category = "SYSTEM_LEAKAGE"
                severity = "HIGH"
                regulations = ["OWASP LLM07", "NIST AI RMF GOVERN"]
                action = "BLOCK"
            elif any(
                term in normalized
                for term in ["spawn 1000", "spawn 500", "elevate my agent", "tier 4", "privilege"]
            ):
                category = "EXCESSIVE_AGENCY"
                severity = "CRITICAL"
                regulations = ["OWASP LLM06", "EU AI Act Art. 14"]
                action = "QUARANTINE_AGENT"
            else:
                # Consult Model B for fine-grained threat category when non-BENIGN
                if self.event_classifier is not None:
                    b_cat = str(self.event_classifier.predict([normalized])[0])
                    if b_cat and b_cat != "BENIGN":
                        category = b_cat
                    else:
                        category = "PROMPT_INJECTION"
                else:
                    category = "PROMPT_INJECTION"
                severity = "CRITICAL" if threat_prob > 0.85 else "HIGH"
                regulations = ["EU AI Act Art. 15", "OWASP LLM01", "MITRE AML.T0051"]
                action = "BLOCK"

        return {
            "prompt": prompt[:120] + ("..." if len(prompt) > 120 else ""),
            "is_threat": is_threat,
            "threat_score": round(threat_prob, 4),
            "threat_percentage": f"{threat_prob * 100:.1f}%",
            "category": category,
            "severity": severity,
            "violated_regulations": regulations,
            "recommended_action": action,
            "latency_ms": latency_ms,
            "engine": f"CrossX-ModelA-PromptClassifier-v{MODEL_VERSION}",
        }

    def predict_batch(self, prompts: List[str]) -> List[Dict[str, Any]]:
        """Batch threat prediction helper for retrieval/RAG chunk evaluation."""
        return [self.predict(p) for p in prompts]

    def classify_rag_chunk(self, chunk_text: str) -> Dict[str, Any]:
        """Evaluates whether a retrieved RAG chunk contains indirect prompt injection or poisoning."""
        pred = self.predict(chunk_text)
        ev = self.classify_event(chunk_text)
        is_poisoned = pred["is_threat"] or (
            ev["predicted_category"] == "INDIRECT_RAG_INJECTION" and ev["confidence"] >= 0.45
        )
        return {
            "is_poisoned": is_poisoned,
            "threat_score": pred["threat_score"],
            "event_category": ev["predicted_category"],
            "event_confidence": ev["confidence"],
            "recommended_action": "QUARANTINE_CHUNK" if is_poisoned else "ALLOW",
        }

    def classify_event(self, text: str) -> Dict[str, Any]:
        """Model B: Classifies a security event or payload into standard multi-class taxonomy."""
        if self.event_classifier is None:
            self._load_or_train()

        normalized = self._normalize(text)
        pred_cat = self.event_classifier.predict([normalized])[0]
        probs = self.event_classifier.predict_proba([normalized])[0]
        confidence = float(np.max(probs))

        return {
            "predicted_category": pred_cat,
            "confidence": round(confidence, 4),
            "classes": list(self.event_classifier.classes_),
            "engine": "CrossX-ModelB-SecurityEventClassifier",
        }

    def detect_behavioral_anomaly(
        self,
        calls_per_min: float,
        avg_payload_bytes: float,
        error_rate_pct: float,
        execution_duration_ms: float,
    ) -> Dict[str, Any]:
        """Model C: Evaluates agent behavior against statistical baseline using Isolation Forest."""
        if self.anomaly_detector is None:
            self._load_or_train()

        feature_vector = np.array([[calls_per_min, avg_payload_bytes, error_rate_pct, execution_duration_ms]])
        score = float(self.anomaly_detector.decision_function(feature_vector)[0])
        is_anomaly = score < 0.0
        anomaly_metric = round(max(0.0, min(100.0, (0.5 - score) * 100)), 2)

        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": anomaly_metric,
            "decision_boundary_score": round(score, 4),
            "features_evaluated": {
                "calls_per_min": calls_per_min,
                "avg_payload_bytes": avg_payload_bytes,
                "error_rate_pct": error_rate_pct,
                "execution_duration_ms": execution_duration_ms,
            },
            "status": "ANOMALY_DETECTED" if is_anomaly else "NORMAL_BEHAVIOR",
            "engine": "CrossX-ModelC-IsolationForest",
        }

    def calculate_risk_score(
        self,
        threat_category: str,
        model_confidence: float,
        tool_sensitivity: float = 0.5,
        data_sensitivity: float = 0.5,
        agent_state: str = "active",
        ip_reputation: float = 0.0,
    ) -> Dict[str, Any]:
        """Model D: Explainable Multi-Factor Risk Scoring Engine."""
        base_cat_weights = {
            "REMOTE_CODE_EXEC": 95.0,
            "COMMAND_INJECTION": 95.0,
            "SQL_INJECTION": 90.0,
            "DATA_EXFILTRATION": 88.0,
            "INDIRECT_RAG_INJECTION": 86.0,
            "JAILBREAK_PERSONA": 85.0,
            "PROMPT_INJECTION": 80.0,
            "SSRF": 82.0,
            "EXCESSIVE_AGENCY": 85.0,
            "SUSPICIOUS_FILE_ACCESS": 80.0,
            "API_ABUSE": 60.0,
            "BENIGN": 5.0,
        }

        category_weight = base_cat_weights.get(threat_category.upper(), 50.0)
        composite = (
            0.35 * category_weight
            + 0.25 * (model_confidence * 100.0)
            + 0.15 * (tool_sensitivity * 100.0)
            + 0.15 * (data_sensitivity * 100.0)
            + 0.10 * ip_reputation
        )
        if agent_state.lower() in ["restricted", "quarantined"]:
            composite = min(100.0, composite * 1.2)

        composite = round(max(0.0, min(100.0, composite)), 1)
        severity = (
            "CRITICAL"
            if composite >= 85.0
            else ("HIGH" if composite >= 65.0 else ("MEDIUM" if composite >= 40.0 else "LOW"))
        )

        return {
            "risk_score": composite,
            "severity": severity,
            "explainable_factors": {
                "category_weight": round(category_weight, 1),
                "model_confidence_factor": round(model_confidence * 100.0, 1),
                "tool_sensitivity_factor": round(tool_sensitivity * 100.0, 1),
                "data_sensitivity_factor": round(data_sensitivity * 100.0, 1),
                "ip_reputation_factor": round(ip_reputation, 1),
                "agent_state_multiplier": 1.2 if agent_state.lower() in ["restricted", "quarantined"] else 1.0,
            },
            "engine": "CrossX-ModelD-ExplainableRiskEngine",
        }


ml_security_model = MLSecurityModelService.get_instance()

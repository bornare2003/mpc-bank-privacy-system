"""
anomaly_detector.py
────────────────────────────────────────────────────────────────────────────────
ML-based insider threat detection using Isolation Forest.

Purpose:
    Detects suspicious insider query behaviour patterns by analysing
    metadata about MPC queries — NOT the content of the queries themselves
    (which remains private via MPC).

    This is the second layer of the defence system:
        Layer 1 — MPC:  prevents insiders from SEEING customer data
        Layer 2 — ML:   detects insiders BEHAVING suspiciously

Key insight for dissertation:
    The ML model only analyses query metadata (time, frequency, pattern).
    It never sees customer financial data — MPC guarantees that.
    So privacy is preserved even in the detection layer.

Features used for anomaly detection:
    - hour_of_day        : what hour the query was made (0-23)
    - queries_last_hour  : how many queries this user made in the last hour
    - queries_last_day   : how many queries this user made today
    - avg_query_gap_secs : average time between this user's queries
    - is_weekend         : whether query was on a weekend (0 or 1)
    - query_type_encoded : type of query (0=balance, 1=loan)

Author : Prasad Ashok Bornare— C5049979
────────────────────────────────────────────────────────────────────────────────
"""

import numpy as np
import random
from datetime import datetime, timedelta


# ── Feature engineering ───────────────────────────────────────────────────────

FEATURE_NAMES = [
    'hour_of_day',
    'queries_last_hour',
    'queries_last_day',
    'avg_query_gap_secs',
    'is_weekend',
    'query_type_encoded',
]


def extract_features(query_log: list, current_query: dict) -> list:
    """
    Extract behavioural features from a query event.

    Args:
        query_log     : List of previous query dicts for this user
        current_query : The current query being evaluated

    Returns:
        Feature vector as a list of floats
    """
    ts = current_query.get('timestamp', datetime.now())

    hour_of_day       = ts.hour
    is_weekend        = int(ts.weekday() >= 5)
    query_type_encoded = 0 if current_query.get('query_type') == 'balance' else 1

    # Count queries in last hour and last day
    one_hour_ago = ts - timedelta(hours=1)
    one_day_ago  = ts - timedelta(days=1)

    recent_queries = [
        q for q in query_log
        if q.get('timestamp', ts) >= one_day_ago
    ]
    queries_last_hour = sum(
        1 for q in recent_queries
        if q.get('timestamp', ts) >= one_hour_ago
    )
    queries_last_day = len(recent_queries)

    # Average gap between queries
    if len(query_log) >= 2:
        timestamps = sorted(q['timestamp'] for q in query_log if 'timestamp' in q)
        gaps = [
            (timestamps[i+1] - timestamps[i]).total_seconds()
            for i in range(len(timestamps) - 1)
        ]
        avg_query_gap_secs = float(np.mean(gaps)) if gaps else 300.0
    else:
        avg_query_gap_secs = 300.0   # default 5 minutes

    return [
        float(hour_of_day),
        float(queries_last_hour),
        float(queries_last_day),
        float(avg_query_gap_secs),
        float(is_weekend),
        float(query_type_encoded),
    ]


# ── Training data generation ──────────────────────────────────────────────────

def generate_normal_behaviour(n: int = 500) -> np.ndarray:
    """
    Generate synthetic normal employee query behaviour for training.

    Normal behaviour characteristics:
        - Queries during business hours (8am-6pm)
        - Moderate query frequency (5-30 per day)
        - Regular gaps between queries (60-600 seconds)
        - Rarely queries on weekends

    Args:
        n: Number of normal behaviour samples to generate

    Returns:
        numpy array of shape (n, 6)
    """
    random.seed(42)
    np.random.seed(42)
    samples = []

    for _ in range(n):
        hour              = random.randint(8, 18)           # business hours
        queries_last_hour = random.randint(1, 8)            # low-moderate
        queries_last_day  = random.randint(5, 30)           # reasonable daily load
        avg_gap           = random.uniform(60, 600)         # 1-10 min gaps
        is_weekend        = int(random.random() < 0.05)     # rarely on weekends
        query_type        = random.randint(0, 1)

        samples.append([
            float(hour),
            float(queries_last_hour),
            float(queries_last_day),
            float(avg_gap),
            float(is_weekend),
            float(query_type),
        ])

    return np.array(samples)


def generate_attack_behaviour(n: int = 50) -> np.ndarray:
    """
    Generate synthetic insider attack behaviour for evaluation only.
    NOT used in training — Isolation Forest is unsupervised.

    Attack behaviour characteristics:
        - Queries at unusual hours (late night, early morning)
        - Very high query frequency (data harvesting)
        - Very short gaps between queries (automated scraping)
        - Active on weekends

    Args:
        n: Number of attack samples to generate

    Returns:
        numpy array of shape (n, 6)
    """
    random.seed(99)
    samples = []

    for _ in range(n):
        # Mix of attack patterns
        attack_type = random.randint(0, 2)

        if attack_type == 0:
            # Late-night data harvesting
            hour              = random.choice([0, 1, 2, 3, 22, 23])
            queries_last_hour = random.randint(50, 200)
            queries_last_day  = random.randint(200, 1000)
            avg_gap           = random.uniform(1, 10)
            is_weekend        = 1
            query_type        = 0

        elif attack_type == 1:
            # Business hours but extremely high volume
            hour              = random.randint(9, 17)
            queries_last_hour = random.randint(80, 300)
            queries_last_day  = random.randint(500, 2000)
            avg_gap           = random.uniform(0.5, 5)
            is_weekend        = 0
            query_type        = random.randint(0, 1)

        else:
            # Weekend scraping
            hour              = random.randint(0, 23)
            queries_last_hour = random.randint(30, 150)
            queries_last_day  = random.randint(100, 800)
            avg_gap           = random.uniform(2, 15)
            is_weekend        = 1
            query_type        = 1

        samples.append([
            float(hour), float(queries_last_hour),
            float(queries_last_day), float(avg_gap),
            float(is_weekend), float(query_type),
        ])

    return np.array(samples)


# ── Isolation Forest (pure NumPy implementation) ──────────────────────────────

class IsolationTree:
    """Single isolation tree node."""

    def __init__(self, max_depth: int = 8):
        self.max_depth   = max_depth
        self.split_feat  = None
        self.split_val   = None
        self.left        = None
        self.right       = None
        self.size        = 0
        self.is_leaf     = False

    def fit(self, X: np.ndarray, depth: int = 0):
        self.size = len(X)

        if depth >= self.max_depth or len(X) <= 1:
            self.is_leaf = True
            return self

        n_features = X.shape[1]
        self.split_feat = random.randint(0, n_features - 1)

        col = X[:, self.split_feat]
        col_min, col_max = col.min(), col.max()

        if col_min == col_max:
            self.is_leaf = True
            return self

        self.split_val = random.uniform(col_min, col_max)

        left_mask  = col <  self.split_val
        right_mask = col >= self.split_val

        self.left  = IsolationTree(self.max_depth).fit(X[left_mask],  depth + 1)
        self.right = IsolationTree(self.max_depth).fit(X[right_mask], depth + 1)
        return self

    def path_length(self, x: np.ndarray, depth: int = 0) -> float:
        if self.is_leaf or self.split_feat is None:
            return depth + _c(self.size)
        if x[self.split_feat] < self.split_val:
            return self.left.path_length(x, depth + 1)
        return self.right.path_length(x, depth + 1)


def _c(n: int) -> float:
    """Average path length of unsuccessful search in BST."""
    if n <= 1:
        return 0.0
    return 2.0 * (np.log(n - 1) + 0.5772156649) - (2.0 * (n - 1) / n)


class InsiderThreatDetector:
    """
    Isolation Forest anomaly detector for insider threat detection.

    Trained on normal employee query behaviour.
    Flags queries that deviate significantly from normal patterns.

    Usage:
        detector = InsiderThreatDetector()
        detector.train()
        result = detector.predict(features)
    """

    def __init__(self, n_trees: int = 100, max_depth: int = 8,
                 contamination: float = 0.05):
        """
        Args:
            n_trees      : Number of isolation trees in the forest
            max_depth    : Maximum depth of each tree
            contamination: Expected proportion of anomalies (5% default)
        """
        self.n_trees       = n_trees
        self.max_depth     = max_depth
        self.contamination = contamination
        self.trees         = []
        self.threshold     = None
        self.trained       = False
        self._train_data   = None

    def train(self, X: np.ndarray = None):
        """
        Train the Isolation Forest on normal behaviour data.

        Args:
            X: Training data array of shape (n_samples, n_features).
               If None, generates synthetic normal behaviour data.
        """
        if X is None:
            X = generate_normal_behaviour(500)

        self._train_data = X
        self.trees = []

        sample_size = min(256, len(X))

        for _ in range(self.n_trees):
            idx  = np.random.choice(len(X), sample_size, replace=False)
            tree = IsolationTree(self.max_depth).fit(X[idx])
            self.trees.append(tree)

        # Calculate threshold from training data scores
        train_scores = self._anomaly_scores(X)
        self.threshold = float(np.percentile(
            train_scores, (1 - self.contamination) * 100
        ))
        self.trained = True

    def _path_lengths(self, X: np.ndarray) -> np.ndarray:
        """Compute mean path length for each sample across all trees."""
        lengths = np.zeros((len(X), self.n_trees))
        for j, tree in enumerate(self.trees):
            for i, x in enumerate(X):
                lengths[i, j] = tree.path_length(x)
        return lengths.mean(axis=1)

    def _anomaly_scores(self, X: np.ndarray) -> np.ndarray:
        """
        Compute anomaly scores. Higher score = more anomalous.
        Score in range [0, 1]. Score > 0.5 suggests anomaly.
        """
        n = self._train_data.shape[0] if self._train_data is not None else 256
        mean_lengths = self._path_lengths(X)
        scores = 2.0 ** (-mean_lengths / _c(n))
        return scores

    def predict(self, features: list) -> dict:
        """
        Predict whether a query is anomalous.

        Args:
            features: Feature vector from extract_features()

        Returns:
            dict with is_anomaly, score, risk_level, explanation
        """
        if not self.trained:
            raise RuntimeError('Model not trained. Call train() first.')

        x = np.array(features).reshape(1, -1)
        score = float(self._anomaly_scores(x)[0])
        is_anomaly = score > self.threshold

        # Risk level based on score
        if score > 0.75:
            risk_level = 'CRITICAL'
        elif score > 0.65:
            risk_level = 'HIGH'
        elif score > self.threshold:
            risk_level = 'MEDIUM'
        else:
            risk_level = 'LOW'

        # Human-readable explanation
        explanation = _explain(features, is_anomaly)

        return {
            'is_anomaly':  is_anomaly,
            'score':       round(score, 4),
            'threshold':   round(self.threshold, 4),
            'risk_level':  risk_level,
            'explanation': explanation,
            'features':    dict(zip(FEATURE_NAMES, features)),
        }

    def evaluate(self) -> dict:
        """
        Evaluate model performance on normal + attack data.
        Returns accuracy, precision, recall, F1 score.
        """
        normal  = generate_normal_behaviour(200)
        attacks = generate_attack_behaviour(50)

        normal_scores  = self._anomaly_scores(normal)
        attack_scores  = self._anomaly_scores(attacks)

        tp = int(np.sum(attack_scores  > self.threshold))
        tn = int(np.sum(normal_scores  <= self.threshold))
        fp = int(np.sum(normal_scores  > self.threshold))
        fn = int(np.sum(attack_scores  <= self.threshold))

        precision = tp / max(tp + fp, 1)
        recall    = tp / max(tp + fn, 1)
        f1        = 2 * precision * recall / max(precision + recall, 1e-9)
        accuracy  = (tp + tn) / max(tp + tn + fp + fn, 1)

        return {
            'accuracy':          round(accuracy,  4),
            'precision':         round(precision, 4),
            'recall':            round(recall,    4),
            'f1_score':          round(f1,        4),
            'true_positives':    tp,
            'true_negatives':    tn,
            'false_positives':   fp,
            'false_negatives':   fn,
            'normal_scores':     normal_scores.tolist(),
            'attack_scores':     attack_scores.tolist(),
        }


# ── Explanation helper ────────────────────────────────────────────────────────

def _explain(features: list, is_anomaly: bool) -> str:
    """Generate a human-readable explanation of why a query is flagged."""
    hour, q_hour, q_day, gap, weekend, qtype = features
    reasons = []

    if hour < 7 or hour > 20:
        reasons.append(f'query at unusual hour ({int(hour):02d}:00)')
    if q_hour > 30:
        reasons.append(f'very high query rate ({int(q_hour)} queries in last hour)')
    if q_day > 100:
        reasons.append(f'abnormally high daily volume ({int(q_day)} queries today)')
    if gap < 10:
        reasons.append(f'extremely short gaps between queries ({gap:.1f}s avg)')
    if weekend:
        reasons.append('querying on weekend')

    if not is_anomaly:
        return 'Query pattern is within normal range. No suspicious behaviour detected.'
    if reasons:
        return 'Anomaly detected: ' + '; '.join(reasons) + '.'
    return 'Anomaly detected: unusual combination of query features.'


# ── Singleton instance ────────────────────────────────────────────────────────
# Shared trained model used by the dashboard
_detector = None


def get_detector() -> InsiderThreatDetector:
    """Return a trained detector instance (trains once, reused)."""
    global _detector
    if _detector is None:
        _detector = InsiderThreatDetector(n_trees=50, max_depth=8)
        _detector.train()
    return _detector

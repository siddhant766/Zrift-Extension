"""
Concept-Drift Aware Behavioral Biometrics ML Engine
Continuous Zero-Trust Authentication Core
"""

import time
from typing import Dict, List, Tuple, Any, Optional


class ConceptDriftBiometricEngine:
    """
    Uncertainty-Gated Concept-Drift Biometric Engine.
    Distinguishes between:
      1. Normal Baseline User (High Trust > 80%)
      2. Benign Concept Drift (Gradual shift, e.g., fatigue or new keyboard -> Gated retraining via MFA)
      3. Adversarial Hijacking (Sudden discontinuous distribution shift -> Session Lockout)
    """

    FEATURE_WEIGHTS = {
        "meanDwellMs": 0.35,
        "meanFlightMs": 0.25,
        "meanMouseVelocity": 0.20,
        "meanMouseJerk": 0.20,
    }

    def __init__(self):
        # Initial calibrated user baseline (means and standard deviations)
        # Keystroke dwell (ms), flight (ms), mouse velocity (px/s), mouse jerk (px/s³)
        self.baseline = {
            "meanDwellMs": {"mean": 115.0, "std": 22.0},
            "meanFlightMs": {"mean": 160.0, "std": 35.0},
            "meanMouseVelocity": {"mean": 420.0, "std": 110.0},
            "meanMouseJerk": {"mean": 18500.0, "std": 5200.0},
        }

        # Historical buffer of verified samples for continuous retraining
        self.verified_samples: List[Dict[str, float]] = []
        # Quarantined candidate samples waiting for Step-Up MFA verification
        self.quarantine_buffer: List[Dict[str, float]] = []

        # Rolling trust score (0 - 100)
        self.trust_score: float = 96.0
        self.trust_threshold: float = 65.0

        # Live telemetry tracking
        self.drift_magnitude: float = 0.0
        self.total_retraining_events: int = 0
        self.total_batches_processed: int = 0
        self.consecutive_anomalies: int = 0
        self.post_mfa_grace_until: float = 0.0
        self.last_eval_status: str = "Awaiting live telemetry"
        self.last_client_id: str = "ext-node-01"
        self.last_sample: Dict[str, Any] = {}
        self.last_z_scores: Dict[str, float] = {
            "avgDwellZ": 0.0,
            "avgFlightZ": 0.0,
            "avgVelZ": 0.0,
            "avgJerkZ": 0.0,
        }
        self.audit_log: List[Dict[str, Any]] = []

    def log_event(self, event_type: str, details: str, severity: str = "INFO"):
        entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "type": event_type,
            "details": details,
            "severity": severity,
            "trustScore": round(self.trust_score, 1),
        }
        self.audit_log.insert(0, entry)
        if len(self.audit_log) > 50:
            self.audit_log.pop()

    def _calculate_z_scores(self, sample: Dict[str, Any]) -> Dict[str, Optional[float]]:
        """Compute Z-scores only for biometric modalities actually present in the sample."""
        has_keys = float(sample.get("keystrokeCount", 0) or 0) > 0 or float(sample.get("meanDwellMs", 0) or 0) > 0
        has_flight = has_keys and float(sample.get("meanFlightMs", 0) or 0) > 0
        has_mouse = (
            float(sample.get("mouseSampleCount", 0) or 0) > 0
            or float(sample.get("meanMouseVelocity", 0) or 0) > 0
            or float(sample.get("meanMouseJerk", 0) or 0) > 0
        )

        active_flags = {
            "meanDwellMs": has_keys and float(sample.get("meanDwellMs", 0) or 0) > 0,
            "meanFlightMs": has_flight,
            "meanMouseVelocity": has_mouse and float(sample.get("meanMouseVelocity", 0) or 0) > 0,
            "meanMouseJerk": has_mouse and float(sample.get("meanMouseJerk", 0) or 0) > 0,
        }

        z_scores: Dict[str, Optional[float]] = {}
        for feature, stats in self.baseline.items():
            if not active_flags[feature]:
                z_scores[feature] = None
                continue
            val = float(sample[feature])
            z_scores[feature] = abs(val - stats["mean"]) / max(stats["std"], 1e-4)
        return z_scores

    def _adapt_feature_stats(self, samples: List[Dict[str, Any]], alpha: float = 0.35) -> None:
        """Adapt baseline means and tolerances smoothly toward verified samples."""
        for feature in self.baseline:
            valid_vals = [float(s[feature]) for s in samples if float(s.get(feature, 0) or 0) > 0]
            if not valid_vals:
                continue
            avg_val = sum(valid_vals) / len(valid_vals)
            old_mean = self.baseline[feature]["mean"]
            old_std = self.baseline[feature]["std"]
            new_mean = round(old_mean * (1 - alpha) + avg_val * alpha, 2)
            spread = max(abs(avg_val - old_mean) * 0.55, old_std)
            new_std = round(max(old_std, old_std * (1 - alpha * 0.5) + spread * (alpha * 0.5)), 2)
            self.baseline[feature]["mean"] = new_mean
            self.baseline[feature]["std"] = new_std

    def evaluate_batch(
        self, samples: List[Dict[str, Any]], client_id: str = "ext-node-01", bypass_grace: bool = False
    ) -> Tuple[float, str, Dict[str, Any]]:
        """
        Evaluate an incoming batch of biometric samples from the browser extension.
        Returns:
            (new_trust_score, status_message, telemetry_metrics)
        """
        self.last_client_id = client_id or self.last_client_id
        if not samples:
            return self.trust_score, "No active biometric activity", {}

        batch_z_scores = [self._calculate_z_scores(sample) for sample in samples]

        feature_avgs: Dict[str, Optional[float]] = {}
        for feature in self.baseline:
            vals = [z[feature] for z in batch_z_scores if z[feature] is not None]
            feature_avgs[feature] = (sum(vals) / len(vals)) if vals else None

        active_weight_sum = sum(
            self.FEATURE_WEIGHTS[f] for f, val in feature_avgs.items() if val is not None
        )
        if active_weight_sum <= 0:
            return self.trust_score, "No measurable biometric features in batch", {}

        anomaly_metric = sum(
            (self.FEATURE_WEIGHTS[f] / active_weight_sum) * val
            for f, val in feature_avgs.items()
            if val is not None
        )

        avg_dwell_z = feature_avgs["meanDwellMs"] if feature_avgs["meanDwellMs"] is not None else 0.0
        avg_flight_z = feature_avgs["meanFlightMs"] if feature_avgs["meanFlightMs"] is not None else 0.0
        avg_vel_z = feature_avgs["meanMouseVelocity"] if feature_avgs["meanMouseVelocity"] is not None else 0.0
        avg_jerk_z = feature_avgs["meanMouseJerk"] if feature_avgs["meanMouseJerk"] is not None else 0.0

        self.drift_magnitude = round(float(anomaly_metric), 3)
        self.total_batches_processed += 1

        # Preserve latest non-zero observed values for each modality alongside the raw latest sample
        latest = samples[-1]
        merged_sample = dict(self.last_sample)
        for key in ("meanDwellMs", "meanFlightMs", "meanMouseVelocity", "meanMouseJerk", "urlHost", "keystrokeCount", "mouseSampleCount"):
            if latest.get(key) not in (None, 0, 0.0):
                merged_sample[key] = latest[key]
        merged_sample["timestamp"] = latest.get("timestamp", int(time.time() * 1000))
        self.last_sample = merged_sample

        if not bypass_grace and time.time() < self.post_mfa_grace_until:
            self._adapt_feature_stats(samples, alpha=0.35)
            self.consecutive_anomalies = 0
            self.trust_score = min(98.0, max(92.0, self.trust_score))
            status = "Calibrating: Adapting baseline to verified user hardware"
            self.verified_samples.extend(samples)
            if len(self.verified_samples) > 200:
                self.verified_samples = self.verified_samples[-200:]
            self.log_event(
                "BASELINE_CALIBRATED",
                f"Post-MFA calibration batch #{self.total_batches_processed} accepted (Z: {self.drift_magnitude})",
                "INFO",
            )
        elif anomaly_metric < 1.8:
            self.consecutive_anomalies = 0
            recovery_delta = min(2.0, (1.8 - anomaly_metric) * 2)
            self.trust_score = min(98.0, self.trust_score + recovery_delta)
            status = "Verified: Keystroke & mouse trajectory align with user baseline"
            self.verified_samples.extend(samples)
            if len(self.verified_samples) > 200:
                self.verified_samples = self.verified_samples[-200:]
            self.log_event(
                "TELEMETRY_VERIFIED",
                f"Batch #{self.total_batches_processed} verified from {self.last_client_id} (Z: {self.drift_magnitude})",
                "INFO",
            )
        elif anomaly_metric < 3.2:
            self.consecutive_anomalies = 0
            penalty = anomaly_metric * 8.5
            self.trust_score = max(55.0, self.trust_score - penalty)
            status = "Drift Warning: Behavioral variation observed"
            self.quarantine_buffer.extend(samples)
            self.log_event("DRIFT_WARNING", f"Moderate drift detected (Anomaly Z: {self.drift_magnitude})", "WARNING")
        elif not bypass_grace and anomaly_metric < 8.0 and self.consecutive_anomalies == 0:
            self.consecutive_anomalies = 1
            self.trust_score = max(68.0, self.trust_score - 16.0)
            status = "Drift Warning: Elevated single-window variance observed"
            self.quarantine_buffer.extend(samples)
            self.log_event("DRIFT_WARNING", f"Single-batch spike observed (Anomaly Z: {self.drift_magnitude})", "WARNING")
        else:
            self.consecutive_anomalies += 1
            penalty = anomaly_metric * 14.0
            self.trust_score = max(20.0, self.trust_score - penalty)
            status = "ADVERSARIAL_ANOMALY: High deviation detected. Session lock triggered."
            self.quarantine_buffer.extend(samples)
            self.log_event("ADVERSARIAL_DRIFT", f"Severe deviation detected (Anomaly Z: {self.drift_magnitude}). Lock enforced.", "CRITICAL")

        self.last_eval_status = status
        self.last_z_scores = {
            "avgDwellZ": round(avg_dwell_z, 2),
            "avgFlightZ": round(avg_flight_z, 2),
            "avgVelZ": round(avg_vel_z, 2),
            "avgJerkZ": round(avg_jerk_z, 2),
        }

        metrics = {
            "compositeAnomaly": self.drift_magnitude,
            **self.last_z_scores,
            "quarantinedSamples": len(self.quarantine_buffer),
        }

        return round(self.trust_score, 1), status, metrics

    def verify_mfa_and_adapt_baseline(self, success: bool) -> Tuple[bool, str]:
        """
        Human-in-the-Loop Step-Up MFA Oracle.
        Defends against adversarial model poisoning:
        - If MFA is successful: The quarantined drifted samples are confirmed to be BENIGN
          and merged via EMA into the calibrated baseline.
        - If MFA fails: The quarantined data is discarded.
        """
        if not success:
            discarded_count = len(self.quarantine_buffer)
            self.quarantine_buffer.clear()
            self.log_event("MFA_FAILED", f"Failed Step-Up MFA attempt. Discarded {discarded_count} poisoned samples.", "CRITICAL")
            return False, "MFA Verification Failed. Quarantined data purged to prevent baseline poisoning."

        if self.quarantine_buffer:
            self._adapt_feature_stats(self.quarantine_buffer, alpha=0.85)
            self.verified_samples.extend(self.quarantine_buffer)
            if len(self.verified_samples) > 200:
                self.verified_samples = self.verified_samples[-200:]
            self.quarantine_buffer.clear()
            self.total_retraining_events += 1

        self.consecutive_anomalies = 0
        self.post_mfa_grace_until = time.time() + 20.0
        self.trust_score = 96.0
        self.drift_magnitude = 0.0
        self.last_eval_status = "Identity Confirmed. Baseline adaptively retrained."
        self.log_event(
            "BASELINE_RETRAINED",
            f"Step-Up MFA Passed. Retrained baseline with benign drift (Event #{self.total_retraining_events})",
            "SUCCESS",
        )
        return True, "Identity Confirmed. Baseline adaptively retrained to accommodate benign drift."

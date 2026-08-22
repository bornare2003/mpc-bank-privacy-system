"""
test_protocol.py
────────────────────────────────────────────────────────────────────────────────
Unit tests for the MPC Bank Protocol simulation layer.

Tests cover:
    - Secret sharing correctness (reconstruct gives back original value)
    - Secret sharing privacy (shares look random)
    - Balance check query (correct boolean output for all cases)
    - Loan eligibility query (both rules, boundary values, combined logic)
    - Response structure (all required fields present)

Run:
    python3 -m pytest tests/ -v

Author : Prasad Ashok — C5049979
────────────────────────────────────────────────────────────────────────────────
"""

import unittest
import sys
import os

# Allow imports from project root regardless of where pytest is run from
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dashboard.mpc_simulator import (
    secret_share,
    reconstruct,
    mpc_balance_check,
    mpc_loan_eligibility,
    PRIME,
)


# ── Secret Sharing Tests ──────────────────────────────────────────────────────

class TestSecretSharing(unittest.TestCase):
    """Tests for the additive secret sharing scheme."""

    def test_reconstruct_zero(self):
        """Reconstruction of zero must return zero."""
        s1, s2 = secret_share(0)
        self.assertEqual(reconstruct(s1, s2), 0)

    def test_reconstruct_small_value(self):
        """Reconstruction works for small integers."""
        for value in [1, 100, 999, 5000]:
            s1, s2 = secret_share(value)
            self.assertEqual(reconstruct(s1, s2), value,
                             msg=f'Failed for value={value}')

    def test_reconstruct_large_value(self):
        """Reconstruction works for large financial values."""
        for value in [45000, 120000, 999999]:
            s1, s2 = secret_share(value)
            self.assertEqual(reconstruct(s1, s2), value,
                             msg=f'Failed for value={value}')

    def test_shares_differ_from_original(self):
        """Neither share should equal the original value (privacy check)."""
        value = 45000
        s1, s2 = secret_share(value)
        # This could theoretically fail with negligible probability —
        # but with a 2^61-bit field it is safe for testing purposes
        self.assertNotEqual(s1, value)
        self.assertNotEqual(s2, value)

    def test_shares_are_randomised(self):
        """Two calls with the same input should produce different shares."""
        s1a, s2a = secret_share(45000)
        s1b, s2b = secret_share(45000)
        # Both pairs reconstruct correctly but the shares differ
        self.assertNotEqual(s1a, s1b)

    def test_shares_within_field(self):
        """Both shares must be valid field elements (0 <= share < PRIME)."""
        for _ in range(10):
            s1, s2 = secret_share(12345)
            self.assertGreaterEqual(s1, 0)
            self.assertLess(s1, PRIME)
            self.assertGreaterEqual(s2, 0)
            self.assertLess(s2, PRIME)


# ── Balance Check Tests ───────────────────────────────────────────────────────

class TestBalanceCheck(unittest.TestCase):
    """Tests for Query 1: private balance threshold check."""

    def test_balance_above_threshold_returns_1(self):
        r = mpc_balance_check(7500, 5000)
        self.assertEqual(r['result'], 1)

    def test_balance_below_threshold_returns_0(self):
        r = mpc_balance_check(2000, 5000)
        self.assertEqual(r['result'], 0)

    def test_balance_exactly_equal_threshold_returns_1(self):
        """Boundary: balance == threshold should return 1 (>=)."""
        r = mpc_balance_check(5000, 5000)
        self.assertEqual(r['result'], 1)

    def test_zero_balance_returns_0(self):
        r = mpc_balance_check(0, 5000)
        self.assertEqual(r['result'], 0)

    def test_result_label_present(self):
        r = mpc_balance_check(7500, 5000)
        self.assertIn('result_label', r)
        self.assertIsInstance(r['result_label'], str)

    def test_latency_is_positive(self):
        r = mpc_balance_check(7500, 5000)
        self.assertGreater(r['latency_ms'], 0)

    def test_comm_bytes_present(self):
        r = mpc_balance_check(7500, 5000)
        self.assertIn('comm_bytes', r)
        self.assertGreater(r['comm_bytes'], 0)

    def test_shares_present_for_both_servers(self):
        r = mpc_balance_check(7500, 5000)
        self.assertIn('server1', r['shares'])
        self.assertIn('server2', r['shares'])

    def test_server1_shares_are_integers(self):
        r = mpc_balance_check(7500, 5000)
        for key, val in r['shares']['server1'].items():
            self.assertIsInstance(val, int, msg=f'{key} is not an int')

    def test_privacy_note_present(self):
        r = mpc_balance_check(7500, 5000)
        self.assertIn('privacy_note', r)
        self.assertGreater(len(r['privacy_note']), 10)


# ── Loan Eligibility Tests ────────────────────────────────────────────────────

class TestLoanEligibility(unittest.TestCase):
    """Tests for Query 2: private loan eligibility check."""

    def test_fully_eligible_returns_1(self):
        """income=45000, loan=10000, score=700 should be eligible."""
        r = mpc_loan_eligibility(45000, 10000, 700)
        self.assertEqual(r['result'], 1)
        self.assertEqual(r['income_ok'], 1)
        self.assertEqual(r['credit_ok'], 1)

    def test_income_too_low_returns_0(self):
        """income=25000 < 10000*3=30000 — should fail income rule."""
        r = mpc_loan_eligibility(25000, 10000, 700)
        self.assertEqual(r['result'], 0)
        self.assertEqual(r['income_ok'], 0)
        self.assertEqual(r['credit_ok'], 1)

    def test_credit_score_too_low_returns_0(self):
        """score=600 < 650 — should fail credit rule."""
        r = mpc_loan_eligibility(45000, 10000, 600)
        self.assertEqual(r['result'], 0)
        self.assertEqual(r['income_ok'], 1)
        self.assertEqual(r['credit_ok'], 0)

    def test_both_rules_fail_returns_0(self):
        r = mpc_loan_eligibility(15000, 10000, 580)
        self.assertEqual(r['result'], 0)
        self.assertEqual(r['income_ok'], 0)
        self.assertEqual(r['credit_ok'], 0)

    def test_boundary_credit_score_650_passes(self):
        """score exactly 650 should pass the credit rule."""
        r = mpc_loan_eligibility(45000, 10000, 650)
        self.assertEqual(r['credit_ok'], 1)

    def test_boundary_credit_score_649_fails(self):
        """score exactly 649 should fail the credit rule."""
        r = mpc_loan_eligibility(45000, 10000, 649)
        self.assertEqual(r['credit_ok'], 0)

    def test_boundary_income_exactly_3x_loan_passes(self):
        """income exactly 3× loan_amount should pass income rule."""
        r = mpc_loan_eligibility(30000, 10000, 700)
        self.assertEqual(r['income_ok'], 1)

    def test_boundary_income_one_below_3x_fails(self):
        """income one unit below 3× loan_amount should fail."""
        r = mpc_loan_eligibility(29999, 10000, 700)
        self.assertEqual(r['income_ok'], 0)

    def test_required_fields_present(self):
        r = mpc_loan_eligibility(45000, 10000, 700)
        for key in ['result', 'income_ok', 'credit_ok',
                    'latency_ms', 'comm_bytes', 'shares', 'privacy_note']:
            self.assertIn(key, r, msg=f'Missing field: {key}')

    def test_shares_present_for_all_inputs(self):
        r = mpc_loan_eligibility(45000, 10000, 700)
        s1 = r['shares']['server1']
        s2 = r['shares']['server2']
        for key in ['income_share', 'loan_share', 'credit_share']:
            self.assertIn(key, s1, msg=f'Server 1 missing {key}')
            self.assertIn(key, s2, msg=f'Server 2 missing {key}')


if __name__ == '__main__':
    unittest.main(verbosity=2)

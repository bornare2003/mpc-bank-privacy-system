"""
baseline_sql.py
────────────────────────────────────────────────────────────────────────────────
Non-private bank query system using standard SQLite.

This is the PRIVACY-VIOLATING baseline that the MPC protocol replaces.
Every function in this file exposes raw customer data to whoever runs the
query — exactly the insider threat the dissertation addresses.

Used for:
    - Performance comparison in the evaluation chapter
    - Demonstrating the privacy problem that MPC solves

Run directly:
    python3 baseline/baseline_sql.py

Author : Prasad Ashok Bornare— C5049979
────────────────────────────────────────────────────────────────────────────────
"""

import sqlite3
import time
import statistics
import random


# ── Database setup ────────────────────────────────────────────────────────────

def setup_db(n_customers: int = 1000) -> sqlite3.Connection:
    """
    Create an in-memory SQLite database with n_customers test records.

    PRIVACY NOTE: In a real bank, this database stores customer financial
    data in plaintext. Any employee with SELECT privileges can read every row.
    This is the problem MPC is designed to eliminate.

    Args:
        n_customers: Number of test customer records to insert

    Returns:
        SQLite connection with populated customers table
    """
    conn = sqlite3.connect(':memory:')
    c = conn.cursor()
    c.execute('''
        CREATE TABLE customers (
            id            INTEGER PRIMARY KEY,
            balance       REAL,
            annual_income REAL,
            credit_score  INTEGER
        )
    ''')

    random.seed(42)
    rows = [
        (
            i,
            round(random.uniform(1000, 50000), 2),
            round(random.uniform(20000, 120000), 2),
            random.randint(500, 850),
        )
        for i in range(n_customers)
    ]
    c.executemany('INSERT INTO customers VALUES (?,?,?,?)', rows)
    conn.commit()
    return conn


# ── Non-private queries ───────────────────────────────────────────────────────

def query_balance_check(conn: sqlite3.Connection,
                        customer_id: int,
                        threshold: float) -> bool:
    """
    Check if customer balance meets a threshold.

    PRIVACY VIOLATION: The employee or system running this query can see
    the customer's actual balance in row[0]. This is the insider threat.
    MPC replaces this with a computation where no employee ever sees row[0].

    Args:
        conn:        Database connection
        customer_id: Customer record ID
        threshold:   Minimum balance to check against

    Returns:
        True if balance >= threshold, False otherwise
    """
    c = conn.cursor()
    c.execute('SELECT balance FROM customers WHERE id = ?', (customer_id,))
    row = c.fetchone()
    if row:
        # PRIVACY ISSUE: row[0] is the real balance — visible to any employee
        return row[0] >= threshold
    return False


def query_loan_eligibility(conn: sqlite3.Connection,
                           customer_id: int,
                           loan_amount: float) -> bool:
    """
    Check if customer qualifies for a loan.

    PRIVACY VIOLATION: The employee or system can see income and credit_score
    in plaintext. This is exactly the data an insider could misuse or sell.

    Args:
        conn:        Database connection
        customer_id: Customer record ID
        loan_amount: Amount of loan requested

    Returns:
        True if eligible, False otherwise
    """
    c = conn.cursor()
    c.execute(
        'SELECT annual_income, credit_score FROM customers WHERE id = ?',
        (customer_id,)
    )
    row = c.fetchone()
    if row:
        # PRIVACY ISSUE: income and credit_score visible to any employee
        income, score = row[0], row[1]
        return (income >= loan_amount * 3) and (score >= 650)
    return False


# ── Benchmarking ──────────────────────────────────────────────────────────────

def benchmark(n: int = 1000) -> float:
    """
    Benchmark n non-private balance check queries.
    Returns mean latency in milliseconds for comparison with MPC.

    Args:
        n: Number of queries to run

    Returns:
        Mean latency per query in milliseconds
    """
    conn = setup_db()
    times = []

    for i in range(n):
        start = time.perf_counter()
        query_balance_check(conn, i % 1000, 5000.0)
        elapsed = time.perf_counter() - start
        times.append(elapsed * 1000)

    mean   = statistics.mean(times)
    median = statistics.median(times)
    stdev  = statistics.stdev(times)
    total  = sum(times)

    print('=' * 50)
    print(f'Non-private SQL baseline — {n} queries')
    print('=' * 50)
    print(f'  Mean latency   : {mean:.6f} ms')
    print(f'  Median latency : {median:.6f} ms')
    print(f'  Std deviation  : {stdev:.6f} ms')
    print(f'  Total time     : {total:.4f} ms')
    print()
    print('PRIVACY NOTE: In this system, any employee executing these')
    print('queries sees raw customer balance values in plaintext.')
    print('This is the insider threat the MPC protocol eliminates.')
    print('=' * 50)

    return mean


if __name__ == '__main__':
    benchmark(n=1000)

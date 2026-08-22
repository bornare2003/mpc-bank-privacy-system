"""
app.py — MPC Bank Privacy Dashboard
────────────────────────────────────────────────────────────────────────────────
Streamlit dashboard for the dissertation prototype demonstration.

Pages:
    1. Overview            — problem statement and protocol summary
    2. Secret Sharing Demo — interactive visualisation of secret sharing
    3. Query 1             — private balance check
    4. Query 2             — private loan eligibility
    5. Benchmark           — MPC vs non-private SQL performance comparison
    6. Threat Mitigation   — maps attack vectors to protocol defences

Run:
    streamlit run dashboard/app.py

Author : Prasad Ashok Bornare— C5049979
────────────────────────────────────────────────────────────────────────────────
"""

import streamlit as st
import plotly.graph_objects as go
import pandas as pd
import random
import sys
import os

# Allow imports from project root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dashboard.mpc_simulator import (
    secret_share,
    mpc_balance_check,
    mpc_loan_eligibility,
    benchmark_mpc,
    benchmark_baseline,
)

# ── Page configuration ────────────────────────────────────────────────────────
st.set_page_config(
    page_title='MPC Bank Privacy System',
    page_icon='🔐',
    layout='wide',
    initial_sidebar_state='expanded',
)

# ── Sidebar ───────────────────────────────────────────────────────────────────
st.sidebar.title('🔐 MPC Bank System')
st.sidebar.divider()

page = st.sidebar.radio('Navigate', [
    '🏠  Overview',
    '🔑  Secret Sharing Demo',
    '💰  Query 1: Balance Check',
    '🏦  Query 2: Loan Eligibility',
    '📊  Benchmark Comparison',
    '🛡️  Threat Mitigation Analysis',
    '🤖  ML Anomaly Detection',
])

st.sidebar.divider()
st.sidebar.info(
    '**Adversary model:** Semi-honest\n\n'
    '**Protocol:** Additive secret sharing\n\n'
    '**Field:** Prime 2⁶¹ − 1\n\n'
    '**Parties:** 2 bank servers'
)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE 1 — OVERVIEW
# ══════════════════════════════════════════════════════════════════════════════
if page == '🏠  Overview':
    st.title('Mitigating Insider Threats in Financial Sectors')
    st.subheader('Using Secure Multi-Party Computation (MPC)')
    st.divider()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric('Query Types', '2', 'Balance + Loan')
    c2.metric('MPC Parties', '2', 'Semi-honest')
    c3.metric('Privacy Guarantee', '100%', 'No plaintext leak')
    c4.metric('Attack Vectors Mitigated', '5', 'See threat panel')

    st.divider()
    col_l, col_r = st.columns(2)

    with col_l:
        st.subheader('🎯 The Problem')
        st.markdown('''
In traditional banking systems, when a customer submits a financial query —
for example *"do I qualify for a loan?"* — bank employees can see the
customer's full financial data in plaintext: income, credit score, balance.

This creates a critical **insider threat**: any employee or contractor
with database access can misuse or exfiltrate that sensitive data.

**Real-world example:** Morgan Stanley was fined **$35 million in 2022**
after an employee mishandled customer data from decommissioned servers.

Regulations including **GDPR** and the **UK Data Protection Act 2018**
require that such exposure be prevented by design — not just policy.
        ''')

    with col_r:
        st.subheader('✅ The MPC Solution')
        st.markdown('''
This system uses **Secure Multi-Party Computation (MPC)** to ensure:

- Customer data is **split into secret shares** before leaving their device
- **No single bank server ever holds** the complete plaintext
- Query results are computed **jointly** across servers using cryptography
- An insider with **full server access still learns nothing** about the customer

This directly satisfies:
- **GDPR Article 25** — data protection by design and by default
- **UK Data Protection Act 2018**
- The dissertation brief: *"no single employee can view the full request"*
        ''')

    st.divider()
    st.subheader('🔄 Protocol Steps — How It Works')

    steps = [
        ('1️⃣  Customer inputs data',
         'The customer enters their financial data locally on their own device. '
         'Nothing is sent to any server yet.'),
        ('2️⃣  Secret sharing',
         'The data is split into two random shares: s₁ + s₂ ≡ value (mod p). '
         'Neither share alone reveals anything about the original value.'),
        ('3️⃣  Share distribution',
         's₁ is sent to Server 1 and s₂ is sent to Server 2 over a secure channel. '
         'Each server receives one meaningless random number.'),
        ('4️⃣  MPC computation',
         'The two servers jointly evaluate the query (e.g. balance ≥ threshold) '
         'on their shares using a secure comparison circuit. '
         'No raw data is exchanged between servers at any point.'),
        ('5️⃣  Result revealed',
         'Only the boolean result (1 = yes, 0 = no) is returned to the customer. '
         'The underlying financial values remain private throughout.'),
    ]

    for title, desc in steps:
        with st.expander(title):
            st.write(desc)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE 2 — SECRET SHARING DEMO
# ══════════════════════════════════════════════════════════════════════════════
elif page == '🔑  Secret Sharing Demo':
    st.title('🔑 Secret Sharing — Interactive Demo')
    st.markdown(
        'Enter any value below to see exactly how it is split into two random shares. '
        'Neither share on its own reveals the original value.'
    )
    st.divider()

    col1, col2 = st.columns(2)

    with col1:
        value = st.number_input(
            'Enter a secret value (e.g. customer balance £)',
            min_value=1, max_value=999999, value=45000, step=500,
        )
        clicked = st.button('🔀 Generate Secret Shares', use_container_width=True)

    if clicked:
        s1, s2 = secret_share(value)
        PRIME  = 2 ** 61 - 1
        reconstructed = (s1 + s2) % PRIME

        with col1:
            st.divider()
            st.success(f'**Original value:** £{value:,}')
            st.info(f'**Share 1** — sent to Server 1:\n\n`{s1}`')
            st.info(f'**Share 2** — sent to Server 2:\n\n`{s2}`')
            st.success(
                f'**Verification:** ({s1} + {s2}) mod p\n\n'
                f'= **£{reconstructed:,}** ✅  (matches original)'
            )
            st.warning(
                '🔒 **Server 1** sees only its share — a random number with no meaning alone.\n\n'
                '🔒 **Server 2** sees only its share — same guarantee.\n\n'
                '✅ Only by combining **both** shares is the original value recovered.\n\n'
                'An insider with full access to one server learns nothing.'
            )

        with col2:
            fig = go.Figure()
            fig.add_trace(go.Bar(
                name='Customer (holds original)',
                x=['Customer'],
                y=[value],
                marker_color='#2196F3',
                text=[f'£{value:,}'],
                textposition='outside',
            ))
            # Show shares modulo a display value so bars are visible
            display_mod = max(value, 10000)
            fig.add_trace(go.Bar(
                name='Server 1 (holds share only)',
                x=['Server 1'],
                y=[s1 % display_mod],
                marker_color='#4CAF50',
                text=['Random share\n(meaningless alone)'],
                textposition='outside',
            ))
            fig.add_trace(go.Bar(
                name='Server 2 (holds share only)',
                x=['Server 2'],
                y=[s2 % display_mod],
                marker_color='#FF9800',
                text=['Random share\n(meaningless alone)'],
                textposition='outside',
            ))
            fig.update_layout(
                title='What each party holds',
                yaxis_title='Value (shares shown mod display range)',
                barmode='group',
                height=440,
                legend=dict(orientation='h', y=-0.2),
            )
            st.plotly_chart(fig, use_container_width=True)

            st.caption(
                'Note: Share values are shown modulo a display range for visual clarity. '
                'Actual share values are 61-bit integers in the prime field.'
            )


# ══════════════════════════════════════════════════════════════════════════════
# PAGE 3 — BALANCE CHECK
# ══════════════════════════════════════════════════════════════════════════════
elif page == '💰  Query 1: Balance Check':
    st.title('💰 Query 1: Private Balance Check')
    st.markdown(
        'The customer checks whether their balance meets a minimum threshold. '
        '**No bank employee sees the actual balance or threshold at any point.**'
    )
    st.divider()

    col1, col2 = st.columns(2)

    with col1:
        st.subheader('Customer Input')
        balance   = st.number_input('Your balance (£)', 0, 500000, 7500, 100)
        threshold = st.number_input('Threshold to check against (£)', 0, 500000, 5000, 100)
        run = st.button(
            '🔐 Run Private MPC Query', type='primary', use_container_width=True
        )

    if run:
        result = mpc_balance_check(balance, threshold)
        shares = result['shares']

        with col1:
            st.divider()
            if result['result']:
                st.success(f"## {result['result_label']}")
            else:
                st.error(f"## {result['result_label']}")

            m1, m2 = st.columns(2)
            m1.metric('Protocol latency',   f"{result['latency_ms']:.4f} ms")
            m2.metric('Communication cost', f"{result['comm_bytes']} bytes")
            st.info(result['privacy_note'])

        with col2:
            st.subheader('Protocol Trace')

            st.markdown('**Step 1 — Customer secret-shares their inputs:**')
            df = pd.DataFrame({
                'Value':         ['Balance (£)', 'Threshold (£)'],
                'Server 1 sees': [
                    shares['server1']['balance_share'],
                    shares['server1']['threshold_share'],
                ],
                'Server 2 sees': [
                    shares['server2']['balance_share'],
                    shares['server2']['threshold_share'],
                ],
            })
            st.dataframe(df, use_container_width=True, hide_index=True)

            st.markdown('**Step 2 — MPC comparison circuit output:**')
            st.code(
                f"Server 1 holds: balance_share   = {shares['server1']['balance_share']}\n"
                f"Server 2 holds: balance_share   = {shares['server2']['balance_share']}\n"
                f"Neither server can reconstruct  £{balance:,}\n"
                f"\n"
                f"MPC circuit evaluates comparison across both servers...\n"
                f"\n"
                f"Result bit revealed: {result['result']}  "
                f"({'balance ≥ threshold' if result['result'] else 'balance < threshold'})"
            )

            st.markdown('**Step 3 — What each server learns:**')
            cats = ['Knows balance?', 'Knows threshold?', 'Knows result?']
            fig = go.Figure()
            for name, colour in [('Server 1', '#4CAF50'), ('Server 2', '#2196F3')]:
                fig.add_trace(go.Bar(
                    name=name, x=cats, y=[0, 0, 1],
                    marker_color=colour,
                    text=['No ❌', 'No ❌', 'Yes ✅'],
                    textposition='outside',
                ))
            fig.update_layout(
                title='What each server learns from this query',
                yaxis=dict(tickvals=[0, 1], ticktext=['No', 'Yes'], range=[-0.1, 1.4]),
                barmode='group', height=340,
            )
            st.plotly_chart(fig, use_container_width=True)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE 4 — LOAN ELIGIBILITY
# ══════════════════════════════════════════════════════════════════════════════
elif page == '🏦  Query 2: Loan Eligibility':
    st.title('🏦 Query 2: Private Loan Eligibility Check')
    st.markdown(
        'Customer checks whether they qualify for a loan. '
        '**Income, loan amount and credit score are never seen by any bank employee.**'
    )
    st.divider()

    col1, col2 = st.columns(2)

    with col1:
        st.subheader('Customer Input')
        income       = st.number_input('Annual income (£)', 0, 500000, 45000, 1000)
        loan_amount  = st.number_input('Loan amount requested (£)', 0, 500000, 10000, 500)
        credit_score = st.number_input('Credit score', 300, 850, 700, 10)
        run = st.button(
            '🔐 Run Private MPC Query', type='primary', use_container_width=True
        )

        st.divider()
        st.markdown('**Eligibility rules (evaluated inside MPC):**')
        income_check = income >= loan_amount * 3
        credit_check = credit_score >= 650
        st.markdown(
            f"- Income ≥ loan × 3:  £{income:,} ≥ £{loan_amount * 3:,} "
            f"{'✅' if income_check else '❌'}"
        )
        st.markdown(
            f"- Credit score ≥ 650: {credit_score} ≥ 650 "
            f"{'✅' if credit_check else '❌'}"
        )

    if run:
        result = mpc_loan_eligibility(income, loan_amount, credit_score)
        shares = result['shares']

        with col1:
            if result['result']:
                st.success(f"## {result['result_label']}")
            else:
                st.error(f"## {result['result_label']}")

            r1, r2 = st.columns(2)
            r1.metric('Income rule',  '✅ Pass' if result['income_ok'] else '❌ Fail')
            r2.metric('Credit rule',  '✅ Pass' if result['credit_ok'] else '❌ Fail')
            st.metric('Latency', f"{result['latency_ms']:.4f} ms")
            st.info(result['privacy_note'])

        with col2:
            st.subheader('Protocol Trace')

            st.markdown('**Shares distributed to each server:**')
            df = pd.DataFrame({
                'Input':          ['Income (£)', 'Loan amount (£)', 'Credit score'],
                'Server 1 share': [
                    shares['server1']['income_share'],
                    shares['server1']['loan_share'],
                    shares['server1']['credit_share'],
                ],
                'Server 2 share': [
                    shares['server2']['income_share'],
                    shares['server2']['loan_share'],
                    shares['server2']['credit_share'],
                ],
            })
            st.dataframe(df, use_container_width=True, hide_index=True)

            rules  = ['Income rule\n(income ≥ loan×3)',
                      'Credit rule\n(score ≥ 650)',
                      'Overall eligible']
            values = [result['income_ok'], result['credit_ok'], result['result']]
            colours = ['#4CAF50' if v else '#F44336' for v in values]

            fig = go.Figure(go.Bar(
                x=rules, y=values,
                marker_color=colours,
                text=['✅ Pass' if v else '❌ Fail' for v in values],
                textposition='outside',
            ))
            fig.update_layout(
                title='Eligibility rule breakdown',
                yaxis=dict(tickvals=[0, 1], ticktext=['Fail', 'Pass'], range=[-0.1, 1.4]),
                height=340,
            )
            st.plotly_chart(fig, use_container_width=True)


# ══════════════════════════════════════════════════════════════════════════════
# PAGE 5 — BENCHMARKS
# ══════════════════════════════════════════════════════════════════════════════
elif page == '📊  Benchmark Comparison':
    st.title('📊 Performance Benchmark: MPC vs Non-Private SQL')
    st.markdown(
        'Compares the MPC protocol against a standard non-private SQL query. '
        'MPC has higher latency — this is the **privacy-performance trade-off** '
        'discussed critically in the evaluation chapter.'
    )
    st.divider()

    n_queries = st.slider(
        'Number of queries to benchmark', 10, 500, 100, 10,
        help='Higher values give more accurate statistics but take longer to run.'
    )
    run_bench = st.button('▶ Run Benchmark Now', type='primary', use_container_width=True)

    if run_bench:
        with st.spinner(f'Running MPC benchmark ({n_queries} queries)...'):
            mpc = benchmark_mpc(n_queries)
        with st.spinner(f'Running SQL baseline ({n_queries} queries)...'):
            sql = benchmark_baseline(n_queries)

        st.divider()

        # Top metrics
        c1, c2, c3, c4 = st.columns(4)
        c1.metric('MPC mean latency',  f"{mpc['mean']:.4f} ms")
        c2.metric('SQL mean latency',  f"{sql['mean']:.6f} ms")
        overhead = mpc['mean'] / max(sql['mean'], 1e-9)
        c3.metric('Privacy overhead',  f"{overhead:.0f}×",
                  help='How many times slower MPC is vs SQL — expected and acceptable.')
        c4.metric('Queries benchmarked', str(n_queries))

        st.divider()
        col1, col2 = st.columns(2)

        with col1:
            # Box plot — latency distribution
            fig = go.Figure()
            fig.add_trace(go.Box(
                y=mpc['times'], name='MPC (private)',
                marker_color='#2196F3', boxmean=True,
            ))
            fig.add_trace(go.Box(
                y=sql['times'], name='SQL (non-private)',
                marker_color='#F44336', boxmean=True,
            ))
            fig.update_layout(
                title='Latency distribution per query (ms)',
                yaxis_title='Latency (ms)',
                height=420,
            )
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            # Cumulative latency line chart
            mpc_cum = [sum(mpc['times'][:i+1]) for i in range(len(mpc['times']))]
            sql_cum = [sum(sql['times'][:i+1]) for i in range(len(sql['times']))]

            fig2 = go.Figure()
            fig2.add_trace(go.Scatter(
                y=mpc_cum, name='MPC (private)',
                line=dict(color='#2196F3', width=2),
            ))
            fig2.add_trace(go.Scatter(
                y=sql_cum, name='SQL (non-private)',
                line=dict(color='#F44336', width=2, dash='dash'),
            ))
            fig2.update_layout(
                title='Cumulative latency over queries (ms)',
                xaxis_title='Query number',
                yaxis_title='Cumulative latency (ms)',
                height=420,
            )
            st.plotly_chart(fig2, use_container_width=True)

        # Summary statistics table
        st.subheader('Summary statistics')
        summary = pd.DataFrame({
            'Metric':  ['Mean (ms)', 'Median (ms)', 'Std dev (ms)', 'Total (ms)'],
            'MPC (private)': [
                f"{mpc['mean']:.4f}",
                f"{mpc['median']:.4f}",
                f"{mpc['stdev']:.4f}",
                f"{mpc['total']:.2f}",
            ],
            'SQL (non-private)': [
                f"{sql['mean']:.6f}",
                f"{sql['median']:.6f}",
                f"{sql['stdev']:.6f}",
                f"{sql['total']:.4f}",
            ],
        })
        st.dataframe(summary, use_container_width=True, hide_index=True)

        st.info(
            '💡 **Dissertation evaluation note:** The privacy overhead (MPC latency ÷ SQL latency) '
            'is expected and acceptable given the security guarantee provided. '
            'MPC trades computational efficiency for a provable cryptographic privacy property. '
            'Reference these specific numbers in your evaluation chapter discussion of '
            'performance vs security trade-offs.'
        )


# ══════════════════════════════════════════════════════════════════════════════
# PAGE 6 — THREAT MITIGATION
# ══════════════════════════════════════════════════════════════════════════════
elif page == '🛡️  Threat Mitigation Analysis':
    st.title('🛡️ Threat Mitigation Analysis')
    st.markdown(
        'Maps each insider attack vector from the threat model directly to '
        'how the MPC protocol defeats it. '
        'This satisfies **Objective 1** of the dissertation: '
        '*"a documented threat model covering at least five insider attack vectors."*'
    )
    st.divider()

    threats = [
        {
            'vector':    '1. Credential-based data access',
            'desc':      (
                'An employee uses their legitimate database credentials to query '
                'customer financial records directly from the bank database.'
            ),
            'impact':    'High',
            'mitigated': True,
            'how':       (
                'Customer data is never stored in plaintext in the database. '
                'Only secret shares exist on each server. '
                'Database credentials give the insider access only to random field elements '
                'that are computationally indistinguishable from noise.'
            ),
        },
        {
            'vector':    '2. Privilege escalation',
            'desc':      (
                'An insider escalates their database privileges — through social engineering '
                'or exploiting a misconfiguration — to access restricted customer tables.'
            ),
            'impact':    'High',
            'mitigated': True,
            'how':       (
                'Even with full administrator access to a single server, the attacker sees '
                'only one share of each value. Under the semi-honest adversary model, a '
                'single corrupted party learns nothing about the secret beyond the output. '
                'Privilege escalation gains the insider zero additional information.'
            ),
        },
        {
            'vector':    '3. Data exfiltration to external party',
            'desc':      (
                'An employee copies customer financial records and sells them to an '
                'external fraudster, as occurred in the Morgan Stanley breach (2022).'
            ),
            'impact':    'Critical',
            'mitigated': True,
            'how':       (
                'There is no plaintext customer data to exfiltrate. '
                'A single server\'s share has no value to an external fraudster '
                'without the complementary share held by the other server. '
                'The exfiltrated data is cryptographically useless in isolation.'
            ),
        },
        {
            'vector':    '4. Insider-outsider collusion',
            'desc':      (
                'An employee at Server 1 colluddes with an external attacker, '
                'sharing their server\'s data to attempt reconstruction of customer records.'
            ),
            'impact':    'Critical',
            'mitigated': True,
            'how':       (
                'Under the semi-honest 2-party model, collusion involving only one '
                'corrupted server is provably insufficient to reconstruct any secret. '
                'Both servers must be simultaneously and completely compromised. '
                'This raises the attack cost significantly beyond a single insider.'
            ),
        },
        {
            'vector':    '5. Query log analysis',
            'desc':      (
                'An employee systematically mines query logs and access patterns '
                'to infer customer financial behaviour and account details over time.'
            ),
            'impact':    'Medium',
            'mitigated': True,
            'how':       (
                'Only result bits (0 or 1) are ever logged — never financial values. '
                'Long-term pattern analysis on binary outputs yields negligible '
                'information about underlying customer data under standard assumptions. '
                'No inference attack can reconstruct specific account values from boolean results.'
            ),
        },
    ]

    impact_icon = {'High': '🟠', 'Critical': '🔴', 'Medium': '🟡'}

    for t in threats:
        badge = '✅ MITIGATED' if t['mitigated'] else '❌ NOT MITIGATED'
        with st.expander(f"{badge} — {t['vector']}"):
            c1, c2 = st.columns(2)
            with c1:
                st.markdown(f"**Attack description:**\n\n{t['desc']}")
                st.markdown(
                    f"**Impact level:** {impact_icon.get(t['impact'], '⚪')} {t['impact']}"
                )
            with c2:
                st.success(f"**How MPC defeats this:**\n\n{t['how']}")

    st.divider()
    st.subheader('Overall mitigation coverage')

    col1, col2 = st.columns([1, 1])

    mitigated = sum(1 for t in threats if t['mitigated'])

    with col1:
        fig = go.Figure(go.Pie(
            labels=['Mitigated by MPC', 'Not mitigated'],
            values=[mitigated, len(threats) - mitigated],
            hole=0.5,
            marker_colors=['#4CAF50', '#F44336'],
        ))
        fig.update_layout(height=300)
        st.plotly_chart(fig, use_container_width=True)

    with col2:
        st.markdown('### Summary')
        st.success(
            f'**{mitigated} out of {len(threats)} insider attack vectors** '
            f'are fully mitigated by the MPC protocol.'
        )
        st.markdown(
            'Use this analysis directly in your **security evaluation chapter**. '
            'For each attack vector, reference the corresponding section of your '
            'threat model (Objective 1) and show how the protocol design (Objective 2) '
            'addresses it.'
        )
        st.markdown(
            '**Limitation to discuss honestly:** This prototype uses a semi-honest '
            'adversary model. A malicious adversary (who may deviate from the protocol) '
            'requires additional mechanisms such as zero-knowledge proofs or MACs, '
            'which are beyond the scope of this prototype but implemented in '
            'MP-SPDZ\'s MASCOT virtual machine.'
        )
elif page == '🤖  ML Anomaly Detection':
    from dashboard.ml_page import render
    render()
"""
ml_page.py
"""

import streamlit as st
import plotly.graph_objects as go
import pandas as pd
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.anomaly_detector import (
    get_detector,
    FEATURE_NAMES,
    generate_normal_behaviour,
    generate_attack_behaviour,
)


def render():
    """Render the ML anomaly detection page."""

    st.title('🤖 ML Anomaly Detection — Insider Threat Layer')
    st.markdown('''
This page adds a **second layer of defence** on top of the MPC protocol.

| Layer | Technology | What it does |
|-------|-----------|--------------|
| Layer 1 | MPC | Prevents insiders from **seeing** customer data |
| Layer 2 | ML (Isolation Forest) | Detects insiders **behaving** suspiciously |

The ML model analyses only query **metadata** — time, frequency, patterns.
It never sees customer financial data, which MPC keeps private.
    ''')
    st.divider()

    # ── Train model ───────────────────────────────────────────────────────────
    with st.spinner('Training Isolation Forest on 500 normal behaviour samples...'):
        detector = get_detector()
    st.success('✅ Isolation Forest trained — ready to detect anomalies')

    tab1, tab2, tab3 = st.tabs([
        '🔍 Live Query Scanner',
        '📊 Model Evaluation',
        '🧪 Simulate Attack Scenarios',
    ])

    # ═════════════════════════════════════════════════════════════════════════
    # TAB 1 — LIVE SCANNER
    # ═════════════════════════════════════════════════════════════════════════
    with tab1:
        st.subheader('Enter query metadata to check if it looks suspicious')
        st.caption(
            'These are behavioural features — not customer financial data. '
            'MPC ensures financial data is never visible here.'
        )

        col1, col2 = st.columns(2)

        with col1:
            hour        = st.slider('Hour of query (0 = midnight, 14 = 2pm)', 0, 23, 14)
            q_last_hour = st.number_input('Queries made in the last hour', 0, 500, 5, 1)
            q_last_day  = st.number_input('Total queries made today', 0, 2000, 20, 5)

        with col2:
            avg_gap    = st.number_input(
                'Average gap between queries (seconds)', 1, 3600, 300, 10
            )
            is_weekend = st.selectbox('Day type', ['Weekday', 'Weekend'])
            qtype      = st.selectbox('Query type', ['Balance Check', 'Loan Eligibility'])

        features = [
            float(hour),
            float(q_last_hour),
            float(q_last_day),
            float(avg_gap),
            float(1 if is_weekend == 'Weekend' else 0),
            float(0 if qtype == 'Balance Check' else 1),
        ]

        scan = st.button('🔍 Analyse This Query', type='primary', use_container_width=True)

        if scan:
            result = detector.predict(features)
            st.divider()

            # Result banner
            if result['is_anomaly']:
                if result['risk_level'] == 'CRITICAL':
                    st.error(f"## 🚨 CRITICAL — Anomaly Detected")
                elif result['risk_level'] == 'HIGH':
                    st.error(f"## 🔴 HIGH RISK — Anomaly Detected")
                else:
                    st.warning(f"## 🟠 MEDIUM RISK — Anomaly Detected")
            else:
                st.success('## ✅ Normal — No Suspicious Behaviour Detected')

            # Metrics
            m1, m2, m3 = st.columns(3)
            m1.metric('Anomaly score',   str(result['score']),
                      help='Higher = more anomalous. Above threshold = flagged.')
            m2.metric('Threshold',       str(result['threshold']))
            m3.metric('Risk level',      result['risk_level'])

            st.markdown(f"**Analysis:** {result['explanation']}")

            # Feature radar / bar chart
            colour = '#F44336' if result['is_anomaly'] else '#4CAF50'
            fig = go.Figure(go.Bar(
                x=FEATURE_NAMES,
                y=features,
                marker_color=colour,
                text=[f'{v:.0f}' for v in features],
                textposition='outside',
            ))
            fig.update_layout(
                title='Query behaviour features',
                yaxis_title='Value',
                height=340,
            )
            st.plotly_chart(fig, use_container_width=True)

            # Feature table
            st.markdown('**Feature breakdown:**')
            df = pd.DataFrame({
                'Feature':     FEATURE_NAMES,
                'Value':       features,
                'Normal range': [
                    '8 – 18',
                    '1 – 8',
                    '5 – 30',
                    '60 – 600',
                    '0 (weekday)',
                    '0 or 1',
                ],
            })
            st.dataframe(df, use_container_width=True, hide_index=True)

    # ═════════════════════════════════════════════════════════════════════════
    # TAB 2 — MODEL EVALUATION
    # ═════════════════════════════════════════════════════════════════════════
    with tab2:
        st.subheader('How well does the model detect attacks?')

        with st.spinner('Running evaluation on normal and attack data...'):
            metrics = detector.evaluate()

        # Performance metrics
        c1, c2, c3, c4 = st.columns(4)
        c1.metric('Accuracy',  f"{metrics['accuracy']*100:.1f}%",
                  help='Overall correct classifications')
        c2.metric('Precision', f"{metrics['precision']*100:.1f}%",
                  help='Of flagged queries, how many were real attacks')
        c3.metric('Recall',    f"{metrics['recall']*100:.1f}%",
                  help='Of real attacks, how many were caught')
        c4.metric('F1 Score',  f"{metrics['f1_score']*100:.1f}%",
                  help='Balance between precision and recall')

        st.divider()
        col1, col2 = st.columns(2)

        with col1:
            # Score distribution histogram
            fig = go.Figure()
            fig.add_trace(go.Histogram(
                x=metrics['normal_scores'],
                name='Normal behaviour',
                marker_color='#4CAF50',
                opacity=0.75,
                nbinsx=30,
            ))
            fig.add_trace(go.Histogram(
                x=metrics['attack_scores'],
                name='Attack behaviour',
                marker_color='#F44336',
                opacity=0.75,
                nbinsx=30,
            ))
            fig.add_vline(
                x=detector.threshold,
                line_dash='dash',
                line_color='orange',
                annotation_text=f'Decision threshold ({detector.threshold:.3f})',
                annotation_position='top right',
            )
            fig.update_layout(
                title='Anomaly score distribution',
                xaxis_title='Anomaly score',
                yaxis_title='Number of samples',
                barmode='overlay',
                height=400,
                legend=dict(orientation='h', y=-0.2),
            )
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            # Confusion matrix heatmap
            cm_values = [
                [metrics['true_negatives'],  metrics['false_positives']],
                [metrics['false_negatives'], metrics['true_positives']],
            ]
            fig2 = go.Figure(go.Heatmap(
                z=cm_values,
                x=['Predicted: Normal', 'Predicted: Attack'],
                y=['Actual: Normal', 'Actual: Attack'],
                colorscale='RdYlGn',
                text=[[str(v) for v in row] for row in cm_values],
                texttemplate='<b>%{text}</b>',
                showscale=False,
            ))
            fig2.update_layout(
                title='Confusion matrix',
                height=400,
            )
            st.plotly_chart(fig2, use_container_width=True)

        # Confusion matrix explanation
        st.markdown('**Confusion matrix breakdown:**')
        cm_df = pd.DataFrame({
            'Metric':       ['True Negatives (TN)', 'False Positives (FP)',
                             'False Negatives (FN)', 'True Positives (TP)'],
            'Count':        [metrics['true_negatives'],  metrics['false_positives'],
                             metrics['false_negatives'], metrics['true_positives']],
            'Meaning':      [
                'Normal queries correctly identified as safe',
                'Normal queries wrongly flagged as attacks (false alarms)',
                'Attack queries that slipped through undetected',
                'Attack queries correctly identified and flagged',
            ],
        })
        st.dataframe(cm_df, use_container_width=True, hide_index=True)

        st.info(
            '💡 **Dissertation evaluation note:** The key metric for a security system '
            'is **Recall** — catching as many real attacks as possible. '
            'False Positives (false alarms) are acceptable at low rates. '
            'Discuss this trade-off explicitly in your evaluation chapter. '
            'Reference the confusion matrix numbers above directly.'
        )

    # ═════════════════════════════════════════════════════════════════════════
    # TAB 3 — SIMULATE ATTACKS
    # ═════════════════════════════════════════════════════════════════════════
    with tab3:
        st.subheader('Simulate known insider attack patterns')
        st.markdown(
            'These scenarios are based on real insider threat taxonomies '
            '(CERT 2019, Nurse et al. 2014) referenced in your literature review.'
        )

        attack_scenarios = {
            'Late-night data harvesting': {
                'features': [2.0, 150.0, 800.0, 2.0, 1.0, 0.0],
                'desc': (
                    'An employee runs automated queries at 2am on a weekend, '
                    'harvesting 150 customer balance records per hour. '
                    'Matches the data exfiltration attack vector in your threat model.'
                ),
            },
            'Business hours mass scraping': {
                'features': [10.0, 200.0, 1500.0, 1.5, 0.0, 0.0],
                'desc': (
                    'Insider uses a script during working hours to query 200 accounts '
                    'per hour with 1.5 second gaps — characteristic of automated tools. '
                    'Matches credential-based mass access in your threat model.'
                ),
            },
            'Weekend loan record scraping': {
                'features': [3.0, 100.0, 600.0, 5.0, 1.0, 1.0],
                'desc': (
                    'Employee queries 100 loan eligibility records per hour at 3am '
                    'on a Saturday. Unusual combination of hour, volume and query type. '
                    'Matches privilege escalation + weekend access pattern.'
                ),
            },
            'Subtle slow attack': {
                'features': [9.0, 15.0, 80.0, 45.0, 0.0, 0.0],
                'desc': (
                    'Insider deliberately stays below obvious thresholds — '
                    '15 queries/hour during business hours — but over days this '
                    'accumulates to exfiltrate thousands of records. '
                    'Tests model sensitivity at lower anomaly levels.'
                ),
            },
        }

        chosen = st.selectbox('Choose attack scenario', list(attack_scenarios.keys()))
        scenario = attack_scenarios[chosen]

        if st.button('🧪 Run Simulation', type='primary', use_container_width=True):
            result = detector.predict(scenario['features'])
            st.divider()

            st.markdown(f"**Scenario:** {scenario['desc']}")
            st.divider()

            if result['is_anomaly']:
                st.error(f"## 🚨 {result['risk_level']} — Attack Detected by ML Model")
            else:
                st.warning('## ⚠️ Not Flagged — Below Detection Threshold')
                st.markdown(
                    'This represents a **false negative** — a real attack that slipped '
                    'through. Discuss in your evaluation chapter as a system limitation '
                    'and suggest threshold tuning or additional features as future work.'
                )

            c1, c2 = st.columns(2)
            c1.metric('Anomaly score', result['score'])
            c2.metric('Risk level',    result['risk_level'])

            st.markdown(f"**Model explanation:** {result['explanation']}")

            # Feature comparison: this attack vs normal
            normal_avg = [13.0, 4.0, 17.0, 280.0, 0.05, 0.5]
            fig = go.Figure()
            fig.add_trace(go.Bar(
                name='This attack',
                x=FEATURE_NAMES,
                y=scenario['features'],
                marker_color='#F44336',
            ))
            fig.add_trace(go.Bar(
                name='Normal average',
                x=FEATURE_NAMES,
                y=normal_avg,
                marker_color='#4CAF50',
            ))
            fig.update_layout(
                title='Attack features vs normal baseline',
                barmode='group',
                height=360,
            )
            st.plotly_chart(fig, use_container_width=True)
"""
ml_page.py
────────────────────────────────────────────────────────────────────────────────
ML Anomaly Detection page for the Streamlit dashboard.

HOW TO ADD THIS TO YOUR PROJECT:
    1. Copy anomaly_detector.py into your ml/ folder
    2. Create ml/__init__.py (empty file)
    3. Copy this file into your dashboard/ folder as ml_page.py
    4. Add the following lines to your dashboard/app.py sidebar navigation:

        In the radio list, add:
            '🤖  ML Anomaly Detection',

        At the bottom of app.py, add:
            elif page == '🤖  ML Anomaly Detection':
                from dashboard.ml_page import render
                render()

────────────────────────────────────────────────────────────────────────────────
"""

import streamlit as st
import plotly.graph_objects as go
import pandas as pd
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.anomaly_detector import (
    get_detector,
    FEATURE_NAMES,
    generate_normal_behaviour,
    generate_attack_behaviour,
)


def render():
    """Render the ML anomaly detection page."""

    st.title('🤖 ML Anomaly Detection — Insider Threat Layer')
    st.markdown('''
This page adds a **second layer of defence** on top of the MPC protocol.

| Layer | Technology | What it does |
|-------|-----------|--------------|
| Layer 1 | MPC | Prevents insiders from **seeing** customer data |
| Layer 2 | ML (Isolation Forest) | Detects insiders **behaving** suspiciously |

The ML model analyses only query **metadata** — time, frequency, patterns.
It never sees customer financial data, which MPC keeps private.
    ''')
    st.divider()

    # ── Train model ───────────────────────────────────────────────────────────
    with st.spinner('Training Isolation Forest on 500 normal behaviour samples...'):
        detector = get_detector()
    st.success('✅ Isolation Forest trained — ready to detect anomalies')

    tab1, tab2, tab3 = st.tabs([
        '🔍 Live Query Scanner',
        '📊 Model Evaluation',
        '🧪 Simulate Attack Scenarios',
    ])

    # ═════════════════════════════════════════════════════════════════════════
    # TAB 1 — LIVE SCANNER
    # ═════════════════════════════════════════════════════════════════════════
    with tab1:
        st.subheader('Enter query metadata to check if it looks suspicious')
        st.caption(
            'These are behavioural features — not customer financial data. '
            'MPC ensures financial data is never visible here.'
        )

        col1, col2 = st.columns(2)

        with col1:
            hour        = st.slider('Hour of query (0 = midnight, 14 = 2pm)', 0, 23, 14)
            q_last_hour = st.number_input('Queries made in the last hour', 0, 500, 5, 1)
            q_last_day  = st.number_input('Total queries made today', 0, 2000, 20, 5)

        with col2:
            avg_gap    = st.number_input(
                'Average gap between queries (seconds)', 1, 3600, 300, 10
            )
            is_weekend = st.selectbox('Day type', ['Weekday', 'Weekend'])
            qtype      = st.selectbox('Query type', ['Balance Check', 'Loan Eligibility'])

        features = [
            float(hour),
            float(q_last_hour),
            float(q_last_day),
            float(avg_gap),
            float(1 if is_weekend == 'Weekend' else 0),
            float(0 if qtype == 'Balance Check' else 1),
        ]

        scan = st.button('🔍 Analyse This Query', type='primary', use_container_width=True)

        if scan:
            result = detector.predict(features)
            st.divider()

            # Result banner
            if result['is_anomaly']:
                if result['risk_level'] == 'CRITICAL':
                    st.error(f"## 🚨 CRITICAL — Anomaly Detected")
                elif result['risk_level'] == 'HIGH':
                    st.error(f"## 🔴 HIGH RISK — Anomaly Detected")
                else:
                    st.warning(f"## 🟠 MEDIUM RISK — Anomaly Detected")
            else:
                st.success('## ✅ Normal — No Suspicious Behaviour Detected')

            # Metrics
            m1, m2, m3 = st.columns(3)
            m1.metric('Anomaly score',   str(result['score']),
                      help='Higher = more anomalous. Above threshold = flagged.')
            m2.metric('Threshold',       str(result['threshold']))
            m3.metric('Risk level',      result['risk_level'])

            st.markdown(f"**Analysis:** {result['explanation']}")

            # Feature radar / bar chart
            colour = '#F44336' if result['is_anomaly'] else '#4CAF50'
            fig = go.Figure(go.Bar(
                x=FEATURE_NAMES,
                y=features,
                marker_color=colour,
                text=[f'{v:.0f}' for v in features],
                textposition='outside',
            ))
            fig.update_layout(
                title='Query behaviour features',
                yaxis_title='Value',
                height=340,
            )
            st.plotly_chart(fig, use_container_width=True)

            # Feature table
            st.markdown('**Feature breakdown:**')
            df = pd.DataFrame({
                'Feature':     FEATURE_NAMES,
                'Value':       features,
                'Normal range': [
                    '8 – 18',
                    '1 – 8',
                    '5 – 30',
                    '60 – 600',
                    '0 (weekday)',
                    '0 or 1',
                ],
            })
            st.dataframe(df, use_container_width=True, hide_index=True)

    # ═════════════════════════════════════════════════════════════════════════
    # TAB 2 — MODEL EVALUATION
    # ═════════════════════════════════════════════════════════════════════════
    with tab2:
        st.subheader('How well does the model detect attacks?')

        with st.spinner('Running evaluation on normal and attack data...'):
            metrics = detector.evaluate()

        # Performance metrics
        c1, c2, c3, c4 = st.columns(4)
        c1.metric('Accuracy',  f"{metrics['accuracy']*100:.1f}%",
                  help='Overall correct classifications')
        c2.metric('Precision', f"{metrics['precision']*100:.1f}%",
                  help='Of flagged queries, how many were real attacks')
        c3.metric('Recall',    f"{metrics['recall']*100:.1f}%",
                  help='Of real attacks, how many were caught')
        c4.metric('F1 Score',  f"{metrics['f1_score']*100:.1f}%",
                  help='Balance between precision and recall')

        st.divider()
        col1, col2 = st.columns(2)

        with col1:
            # Score distribution histogram
            fig = go.Figure()
            fig.add_trace(go.Histogram(
                x=metrics['normal_scores'],
                name='Normal behaviour',
                marker_color='#4CAF50',
                opacity=0.75,
                nbinsx=30,
            ))
            fig.add_trace(go.Histogram(
                x=metrics['attack_scores'],
                name='Attack behaviour',
                marker_color='#F44336',
                opacity=0.75,
                nbinsx=30,
            ))
            fig.add_vline(
                x=detector.threshold,
                line_dash='dash',
                line_color='orange',
                annotation_text=f'Decision threshold ({detector.threshold:.3f})',
                annotation_position='top right',
            )
            fig.update_layout(
                title='Anomaly score distribution',
                xaxis_title='Anomaly score',
                yaxis_title='Number of samples',
                barmode='overlay',
                height=400,
                legend=dict(orientation='h', y=-0.2),
            )
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            # Confusion matrix heatmap
            cm_values = [
                [metrics['true_negatives'],  metrics['false_positives']],
                [metrics['false_negatives'], metrics['true_positives']],
            ]
            fig2 = go.Figure(go.Heatmap(
                z=cm_values,
                x=['Predicted: Normal', 'Predicted: Attack'],
                y=['Actual: Normal', 'Actual: Attack'],
                colorscale='RdYlGn',
                text=[[str(v) for v in row] for row in cm_values],
                texttemplate='<b>%{text}</b>',
                showscale=False,
            ))
            fig2.update_layout(
                title='Confusion matrix',
                height=400,
            )
            st.plotly_chart(fig2, use_container_width=True)

        # Confusion matrix explanation
        st.markdown('**Confusion matrix breakdown:**')
        cm_df = pd.DataFrame({
            'Metric':       ['True Negatives (TN)', 'False Positives (FP)',
                             'False Negatives (FN)', 'True Positives (TP)'],
            'Count':        [metrics['true_negatives'],  metrics['false_positives'],
                             metrics['false_negatives'], metrics['true_positives']],
            'Meaning':      [
                'Normal queries correctly identified as safe',
                'Normal queries wrongly flagged as attacks (false alarms)',
                'Attack queries that slipped through undetected',
                'Attack queries correctly identified and flagged',
            ],
        })
        st.dataframe(cm_df, use_container_width=True, hide_index=True)

        st.info(
            '💡 **Dissertation evaluation note:** The key metric for a security system '
            'is **Recall** — catching as many real attacks as possible. '
            'False Positives (false alarms) are acceptable at low rates. '
            'Discuss this trade-off explicitly in your evaluation chapter. '
            'Reference the confusion matrix numbers above directly.'
        )

    # ═════════════════════════════════════════════════════════════════════════
    # TAB 3 — SIMULATE ATTACKS
    # ═════════════════════════════════════════════════════════════════════════
    with tab3:
        st.subheader('Simulate known insider attack patterns')
        st.markdown(
            'These scenarios are based on real insider threat taxonomies '
            '(CERT 2019, Nurse et al. 2014) referenced in your literature review.'
        )

        attack_scenarios = {
            'Late-night data harvesting': {
                'features': [2.0, 150.0, 800.0, 2.0, 1.0, 0.0],
                'desc': (
                    'An employee runs automated queries at 2am on a weekend, '
                    'harvesting 150 customer balance records per hour. '
                    'Matches the data exfiltration attack vector in your threat model.'
                ),
            },
            'Business hours mass scraping': {
                'features': [10.0, 200.0, 1500.0, 1.5, 0.0, 0.0],
                'desc': (
                    'Insider uses a script during working hours to query 200 accounts '
                    'per hour with 1.5 second gaps — characteristic of automated tools. '
                    'Matches credential-based mass access in your threat model.'
                ),
            },
            'Weekend loan record scraping': {
                'features': [3.0, 100.0, 600.0, 5.0, 1.0, 1.0],
                'desc': (
                    'Employee queries 100 loan eligibility records per hour at 3am '
                    'on a Saturday. Unusual combination of hour, volume and query type. '
                    'Matches privilege escalation + weekend access pattern.'
                ),
            },
            'Subtle slow attack': {
                'features': [9.0, 15.0, 80.0, 45.0, 0.0, 0.0],
                'desc': (
                    'Insider deliberately stays below obvious thresholds — '
                    '15 queries/hour during business hours — but over days this '
                    'accumulates to exfiltrate thousands of records. '
                    'Tests model sensitivity at lower anomaly levels.'
                ),
            },
        }

        chosen = st.selectbox('Choose attack scenario', list(attack_scenarios.keys()))
        scenario = attack_scenarios[chosen]

        if st.button('🧪 Run Simulation', type='primary', use_container_width=True):
            result = detector.predict(scenario['features'])
            st.divider()

            st.markdown(f"**Scenario:** {scenario['desc']}")
            st.divider()

            if result['is_anomaly']:
                st.error(f"## 🚨 {result['risk_level']} — Attack Detected by ML Model")
            else:
                st.warning('## ⚠️ Not Flagged — Below Detection Threshold')
                st.markdown(
                    'This represents a **false negative** — a real attack that slipped '
                    'through. Discuss in your evaluation chapter as a system limitation '
                    'and suggest threshold tuning or additional features as future work.'
                )

            c1, c2 = st.columns(2)
            c1.metric('Anomaly score', result['score'])
            c2.metric('Risk level',    result['risk_level'])

            st.markdown(f"**Model explanation:** {result['explanation']}")

            # Feature comparison: this attack vs normal
            normal_avg = [13.0, 4.0, 17.0, 280.0, 0.05, 0.5]
            fig = go.Figure()
            fig.add_trace(go.Bar(
                name='This attack',
                x=FEATURE_NAMES,
                y=scenario['features'],
                marker_color='#F44336',
            ))
            fig.add_trace(go.Bar(
                name='Normal average',
                x=FEATURE_NAMES,
                y=normal_avg,
                marker_color='#4CAF50',
            ))
            fig.update_layout(
                title='Attack features vs normal baseline',
                barmode='group',
                height=360,
            )
            st.plotly_chart(fig, use_container_width=True)

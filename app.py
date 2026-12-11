"""SecurePass — Local Password Security Analyzer & Generator (Streamlit UI).

Privacy Guarantees:
- All password evaluation happens strictly in memory inside Python.
- Passwords are never saved to disk, logged, cached, or sent over any network.
"""

from __future__ import annotations

import streamlit as st

from password_analyzer import PasswordAnalysis, analyze_password, generate_secure_password

st.set_page_config(
    page_title="SecurePass — Password Security Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="auto",
)


def _inject_cyber_theme() -> None:
    """Apply a modern dark cybersecurity theme with high-contrast status accents."""
    st.markdown(
        """
        <style>
        /* App background and global dark text */
        :root {
            --primary-color: #06b6d4;
        }
        .stApp {
            background: radial-gradient(circle at top right, #0f1f38 0%, #090e1a 45%, #060911 100%);
            color: #e2e8f0;
        }
        header[data-testid="stHeader"] {
            background: transparent;
        }
        section[data-testid="stSidebar"] {
            background-color: #0b1220;
            border-right: 1px solid #1e293b;
        }
        section[data-testid="stSidebar"] * {
            color: #cbd5e1;
        }
        h1, h2, h3, h4 {
            color: #f8fafc !important;
            letter-spacing: -0.01em;
        }
        p, label, .stMarkdown {
            color: #cbd5e1;
        }

        /* Hero banner */
        .hero-box {
            background: linear-gradient(135deg, rgba(15, 23, 42, 0.95), rgba(17, 34, 58, 0.9));
            border: 1px solid rgba(6, 182, 212, 0.35);
            border-radius: 14px;
            padding: 1.4rem 1.6rem;
            margin-bottom: 1.25rem;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
        }
        .hero-title {
            font-size: 1.85rem;
            font-weight: 700;
            color: #f8fafc;
            margin: 0 0 0.35rem 0;
        }
        .hero-subtitle {
            font-size: 0.98rem;
            color: #94a3b8;
            margin: 0 0 0.85rem 0;
        }
        .pill-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
        }
        .cyber-pill {
            display: inline-block;
            padding: 0.25rem 0.7rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            background: rgba(6, 182, 212, 0.12);
            color: #22d3ee;
            border: 1px solid rgba(34, 211, 238, 0.35);
        }

        /* Cards & strength meter */
        .cyber-card {
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid #1e293b;
            border-radius: 12px;
            padding: 1.1rem 1.25rem;
            margin-bottom: 1rem;
        }
        .meter-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 0.6rem;
        }
        .meter-tier {
            font-size: 1.15rem;
            font-weight: 700;
        }
        .meter-score {
            font-family: monospace;
            font-size: 1.05rem;
            color: #e2e8f0;
            background: #1e293b;
            padding: 0.2rem 0.6rem;
            border-radius: 8px;
        }
        .meter-track {
            width: 100%;
            height: 14px;
            background: #1e293b;
            border-radius: 999px;
            overflow: hidden;
            border: 1px solid #334155;
        }
        .meter-fill {
            height: 100%;
            border-radius: 999px;
            transition: width 0.35s ease, background-color 0.35s ease;
        }

        /* Metric tiles */
        .metric-tile {
            background: rgba(15, 23, 42, 0.9);
            border: 1px solid #1e293b;
            border-radius: 10px;
            padding: 0.85rem 1rem;
            text-align: left;
        }
        .metric-label {
            font-size: 0.78rem;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94a3b8;
            margin-bottom: 0.25rem;
        }
        .metric-value {
            font-size: 1.35rem;
            font-weight: 700;
            color: #f8fafc;
            font-family: monospace;
        }

        /* Inputs, code blocks, checkboxes, sliders & buttons */
        div[data-testid="stTextInput"] input {
            background-color: #0f172a !important;
            color: #f8fafc !important;
            border: 1px solid #334155 !important;
            border-radius: 8px !important;
        }
        div[data-testid="stTextInput"] > div {
            background-color: #0f172a !important;
            border-color: #334155 !important;
        }
        div[data-testid="stTextInput"] input:focus {
            border-color: #06b6d4 !important;
            box-shadow: 0 0 0 1px #06b6d4 !important;
        }
        div[data-testid="stCode"] pre,
        div[data-testid="stCode"] > div {
            background-color: #0f172a !important;
            border: 1px solid #334155 !important;
            border-radius: 10px !important;
        }
        input[type="checkbox"] {
            accent-color: #06b6d4 !important;
        }
        div[data-baseweb="checkbox"] span[aria-checked="true"],
        div[data-testid="stCheckbox"] label span:first-child {
            accent-color: #06b6d4 !important;
        }
        .stButton > button {
            background: linear-gradient(90deg, #0891b2, #0284c7);
            color: #ffffff;
            border: none;
            border-radius: 8px;
            font-weight: 600;
            padding: 0.5rem 1.1rem;
        }
        .stButton > button:hover {
            background: linear-gradient(90deg, #06b6d4, #0ea5e9);
            color: #ffffff;
        }

        /* Tabs */
        button[data-baseweb="tab"] {
            color: #94a3b8 !important;
            font-weight: 600;
        }
        button[data-baseweb="tab"][aria-selected="true"] {
            color: #22d3ee !important;
        }
        div[data-baseweb="tab-highlight"] {
            background-color: #06b6d4 !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_sidebar() -> None:
    """Render privacy guarantees and cybersecurity mentor notes in the sidebar."""
    with st.sidebar:
        st.markdown("### 🔒 Privacy Architecture")
        st.info(
            "SecurePass runs **100% locally** on your machine. Entered passwords are "
            "processed purely in memory and are **never** stored, logged, or sent to any API."
        )

        st.markdown("### 📊 Strength Tiers")
        tiers = [
            ("Very Weak", "1–24", "#ef4444"),
            ("Weak", "25–44", "#f97316"),
            ("Fair", "45–69", "#eab308"),
            ("Strong", "70–84", "#22c55e"),
            ("Very Strong", "85–100", "#06b6d4"),
        ]
        for name, score_range, color in tiers:
            st.markdown(
                f"<div style='display:flex;justify-content:space-between;padding:4px 0;'>"
                f"<span style='color:{color};font-weight:600;'>● {name}</span>"
                f"<span style='font-family:monospace;color:#94a3b8;'>{score_range}</span>"
                f"</div>",
                unsafe_allow_html=True,
            )

        st.markdown("---")
        st.markdown("### 💡 Mentor Tip")
        st.caption(
            "Following NIST SP 800-63B principles, **password length and unpredictability** "
            "matter far more than forcing a single symbol at the end of a short word."
        )


def _render_strength_meter(analysis: PasswordAnalysis) -> None:
    """Render the interactive visual strength meter and key metric tiles."""
    width_pct = max(0, min(100, analysis.score))
    st.markdown(
        f"""
        <div class="cyber-card">
            <div class="meter-header">
                <span class="meter-tier" style="color: {analysis.strength_color};">
                    Strength: {analysis.strength_label}
                </span>
                <span class="meter-score">{analysis.score} / 100</span>
            </div>
            <div class="meter-track">
                <div class="meter-fill" style="width: {width_pct}%; background-color: {analysis.strength_color}; box-shadow: 0 0 12px {analysis.strength_color}66;"></div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col1, col2, col3, col4 = st.columns(4)
    metrics = [
        (col1, "Length", f"{analysis.length} chars"),
        (col2, "Pool Entropy", f"{analysis.estimated_entropy_bits:.1f} bits"),
        (col3, "Effective Entropy", f"{analysis.effective_entropy_bits:.1f} bits"),
        (col4, "Char Pool (R)", f"{analysis.pool_size} chars"),
    ]
    for col, label, value in metrics:
        with col:
            st.markdown(
                f"""
                <div class="metric-tile">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value">{value}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def _render_analysis_details(analysis: PasswordAnalysis) -> None:
    """Render character breakdown, common password alerts, patterns, and tips."""
    breakdown = analysis.character_breakdown

    st.markdown("#### Character Composition")
    c1, c2, c3, c4, c5 = st.columns(5)
    categories = [
        (c1, "Lowercase (a–z)", breakdown.lowercase),
        (c2, "Uppercase (A–Z)", breakdown.uppercase),
        (c3, "Digits (0–9)", breakdown.digits),
        (c4, "Symbols (!@#)", breakdown.symbols),
        (c5, "Space / Other", breakdown.whitespace + breakdown.other_unicode),
    ]
    for col, label, count in categories:
        status_color = "#22c55e" if count > 0 else "#64748b"
        with col:
            st.markdown(
                f"""
                <div class="metric-tile">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value" style="color: {status_color};">{count}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown("")
    left_col, right_col = st.columns(2)

    with left_col:
        st.markdown("#### Threat & Pattern Detection")
        if analysis.is_common_password:
            st.error(f"🚨 **Common Password Risk:** {analysis.common_password_reason}")
        elif analysis.length > 0:
            st.success("✅ Not found in the built-in local common password list.")

        if analysis.detected_patterns:
            for pattern in analysis.detected_patterns:
                st.warning(f"⚠️ {pattern}")
        elif analysis.length > 0 and not analysis.is_common_password:
            st.info("🛡️ No obvious repeats, keyboard walks, sequences, or year patterns detected.")

    with right_col:
        st.markdown("#### Security Recommendations")
        for tip in analysis.recommendations:
            st.markdown(f"- {tip}")

    with st.expander("📘 Why Estimated Entropy Has Limitations (Read This!)"):
        for note in analysis.entropy_limitations:
            st.markdown(f"- {note}")


def _render_analyzer_tab() -> None:
    """Render the Password Analyzer workspace tab."""
    st.markdown("### Analyze a Password Locally")
    st.caption("Type a password below and press Enter to evaluate its strength in memory.")

    input_col, toggle_col = st.columns([4, 1])
    with toggle_col:
        st.markdown("<div style='height: 1.75rem;'></div>", unsafe_allow_html=True)
        show_password = st.checkbox("Show input", value=False, key="show_analyzer_pw")

    with input_col:
        password = st.text_input(
            "Password to analyze",
            type="default" if show_password else "password",
            placeholder="Enter a password to test locally...",
            key="analyzer_input",
        )

    analysis = analyze_password(password)
    _render_strength_meter(analysis)

    if analysis.length > 0:
        st.markdown("")
        _render_analysis_details(analysis)
    else:
        st.info("Enter a password above (or generate one in the **Secure Generator** tab) to inspect its entropy, pattern risks, and recommendations.")


def _render_generator_tab() -> None:
    """Render the CSPRNG-based Secure Password Generator tab."""
    st.markdown("### Generate a Cryptographically Secure Password")
    st.caption(
        "Powered by Python's `secrets` module (OS CSPRNG) — never `random` — with guaranteed category coverage."
    )

    opt_col1, opt_col2 = st.columns([2, 3])
    with opt_col1:
        length = st.slider("Password Length", min_value=8, max_value=64, value=16, step=1)
        exclude_ambiguous = st.checkbox(
            "Exclude ambiguous characters (0, O, 1, l, I)",
            value=False,
        )

    with opt_col2:
        st.markdown("**Character Sets**")
        c_a, c_b = st.columns(2)
        with c_a:
            use_lower = st.checkbox("Lowercase (a–z)", value=True)
            use_digits = st.checkbox("Digits (0–9)", value=True)
        with c_b:
            use_upper = st.checkbox("Uppercase (A–Z)", value=True)
            use_symbols = st.checkbox("Symbols (!@#$...)", value=True)

    if st.button("🔐 Generate Secure Password", type="primary"):
        try:
            generated = generate_secure_password(
                length=length,
                use_lowercase=use_lower,
                use_uppercase=use_upper,
                use_digits=use_digits,
                use_symbols=use_symbols,
                exclude_ambiguous=exclude_ambiguous,
            )
            st.markdown("#### Generated Password (Hover over box to copy)")
            st.code(generated, language=None)

            gen_analysis = analyze_password(generated)
            _render_strength_meter(gen_analysis)
        except ValueError as exc:
            st.error(str(exc))


def main() -> None:
    """Application entrypoint."""
    _inject_cyber_theme()
    _render_sidebar()

    st.markdown(
        """
        <div class="hero-box">
            <div class="hero-title">🛡️ SecurePass — Password Security Analyzer</div>
            <div class="hero-subtitle">
                Evaluate password strength, understand entropy limitations, detect predictable patterns,
                and generate cryptographically secure passwords locally.
            </div>
            <div class="pill-row">
                <span class="cyber-pill">100% Local Processing</span>
                <span class="cyber-pill">Zero Logging & Storage</span>
                <span class="cyber-pill">No External APIs</span>
                <span class="cyber-pill">CSPRNG Powered</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_analyze, tab_generate = st.tabs(
        ["🔍 Password Analyzer", "⚙️ Secure Password Generator"]
    )
    with tab_analyze:
        _render_analyzer_tab()
    with tab_generate:
        _render_generator_tab()


if __name__ == "__main__":
    main()

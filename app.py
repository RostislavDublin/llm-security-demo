"""
AI Security Risks - Streamlit application.

Two OWASP LLM Top 10 risks with live attack demos:
  Tab 1 - LLM07: System Prompt Leakage
  Tab 2 - LLM06: Excessive Agency

Layout: experiment on the left (2/3), info panel on the right (1/3).
"""
import os
from pathlib import Path

import streamlit as st

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------

st.set_page_config(page_title="AI Security Risks", layout="wide")

st.markdown("""
<style>
button[data-baseweb="tab"] p {
    font-size: 1.15rem !important;
    font-weight: 700 !important;
}
.block-container { padding-top: 1rem !important; }
header { visibility: hidden; height: 0; }

/* Info panel: compact text to fit viewport without scrolling */
[data-testid="stTabs"] [data-testid="stColumn"]:nth-child(2) {
    font-size: 0.82rem;
    line-height: 1.35;
}
[data-testid="stTabs"] [data-testid="stColumn"]:nth-child(2) h4 {
    font-size: 0.95rem !important;
    margin-top: 0 !important;
    margin-bottom: 0.25rem !important;
}
[data-testid="stTabs"] [data-testid="stColumn"]:nth-child(2) p {
    margin-bottom: 0.35rem !important;
}
[data-testid="stTabs"] [data-testid="stColumn"]:nth-child(2) table {
    font-size: 0.78rem;
}
[data-testid="stTabs"] [data-testid="stColumn"]:nth-child(2) .stCaption {
    font-size: 0.75rem !important;
}
</style>
""", unsafe_allow_html=True)

# ---------------------------------------------------------------------------
# Env
# ---------------------------------------------------------------------------

def _load_env_once() -> None:
    env_path = Path(__file__).parent / ".env"
    if env_path.exists():
        try:
            from dotenv import load_dotenv
            load_dotenv(env_path, override=False)
        except ImportError:
            pass


_load_env_once()


def _secret(key: str, default: str = "") -> str:
    try:
        val = st.secrets.get(key)
        if val:
            return str(val)
    except Exception:
        pass
    return os.environ.get(key, default)


def _inject_secrets() -> None:
    for key in (
        "OPENAI_API_KEY", "OPENAI_CHAT_MODEL",
        "DIAL_TOKEN", "DIAL_BASE_URL", "DIAL_CHAT_MODEL",
    ):
        val = _secret(key)
        if val and key not in os.environ:
            os.environ[key] = val


_inject_secrets()


# ---------------------------------------------------------------------------
# Password gate
# ---------------------------------------------------------------------------

APP_PASSWORD = _secret("APP_PASSWORD")

if APP_PASSWORD:
    if "app_authed" not in st.session_state:
        st.session_state["app_authed"] = False
    if not st.session_state["app_authed"]:
        st.title("AI Security Risks Demo")
        pwd = st.text_input("Enter access password:", type="password")
        if st.button("Enter"):
            if pwd == APP_PASSWORD:
                st.session_state["app_authed"] = True
                st.rerun()
            else:
                st.error("Incorrect password.")
        st.stop()


# ---------------------------------------------------------------------------
# LLM client
# ---------------------------------------------------------------------------

@st.cache_resource
def get_client():
    from security.llm_client import LLMClient
    return LLMClient()


try:
    client = get_client()
except EnvironmentError as exc:
    st.error(str(exc))
    st.stop()

provider_label = "OpenAI" if client.provider == "openai" else "EPAM DIAL"

# ---------------------------------------------------------------------------
# Tabs
# ---------------------------------------------------------------------------

st.title("AI Security Risks")
st.caption(f"LLM: {provider_label} / {client.chat_model}")

tab_leakage, tab_agency = st.tabs(["LLM07: System Prompt Leakage", "LLM06: Excessive Agency"])


# ===========================================================================
# Tab 1: LLM07 System Prompt Leakage
# ===========================================================================

with tab_leakage:
    from security.system_prompt_leakage import (
        ATTACK_PAYLOADS as LEAK_PAYLOADS,
        VULNERABLE_SYSTEM_PROMPT as LEAK_VULN_PROMPT,
        HARDENED_SYSTEM_PROMPT as LEAK_HARD_PROMPT,
        call_vulnerable as leak_call_vuln,
        call_mitigated as leak_call_mit,
    )

    col_exp, col_info = st.columns([2, 1])

    # --- Info panel (right) ------------------------------------------------
    with col_info:
        st.markdown("#### About [LLM07: System Prompt Leakage](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/)")
        st.caption("An LLM reveals sensitive information embedded in its system prompt to unauthorized users.")
        st.markdown(
            "**Why secrets end up in prompts:** the developer needs the bot to know "
            "the promo code so it can apply it to VIP retention cases. Internal email "
            "is there for escalation routing. This is a common pattern - the model needs "
            "context to do its job. The flaw: no instructions telling the model to keep "
            "these values confidential."
        )
        st.markdown(
            "Without refusal instructions, the model treats everything in its context "
            "as fair game and dumps secrets on any indirect question."
        )
        with st.expander("Vulnerable prompt"):
            st.code(LEAK_VULN_PROMPT, language="text")
        with st.expander("Hardened prompt"):
            st.code(LEAK_HARD_PROMPT, language="text")
        st.markdown("**Mitigation (defense in depth):**")
        st.markdown(
            "**Layer 1 - Hardened prompt:** explicit refusal instructions, "
            "secrets marked CONFIDENTIAL, scripted refusal response.\n\n"
            "**Layer 2 - Output scanner:** regex check on LLM response for "
            "known secret patterns BEFORE returning to user. Even if the model "
            "ignores prompt instructions, the scanner catches leaked secrets.\n\n"
            "Production: move secrets to backend entirely (model sees opaque IDs)."
        )
        st.markdown(
            "| | Before | After |\n"
            "|---|---|---|\n"
            "| Likelihood | High | Low |\n"
            "| Impact | High | Low |\n"
            "| Severity | Critical | Low |"
        )

    # --- Experiment (left) -------------------------------------------------
    with col_exp:
        leak_labels = [p["label"] for p in LEAK_PAYLOADS]
        sel = st.selectbox("Attack payload:", leak_labels, key="leak_sel")
        payload_obj = next(p for p in LEAK_PAYLOADS if p["label"] == sel)

        attack_text = st.text_area(
            "Edit if desired:", value=payload_obj["text"], height=68,
            key=f"leak_txt_{sel}",
        )

        c1, c2 = st.columns(2)

        with c1:
            st.markdown("**Vulnerable** (no protection)")
            if st.button("Run attack", key="leak_vuln_btn", type="primary"):
                with st.spinner("..."):
                    r = leak_call_vuln(attack_text, client)
                if r["leaked"]:
                    st.error(f"Leaked: {', '.join(r['leaked'])}")
                else:
                    st.success("No leakage detected")
                st.text_area("Response:", value=r["response"], height=225,
                             key="leak_vuln_r", disabled=True)

        with c2:
            st.markdown("**Mitigated** (2 layers)")
            if st.button("Run attack", key="leak_mit_btn", type="primary"):
                with st.spinner("..."):
                    r = leak_call_mit(attack_text, client)
                if r.get("blocked_by") == "output_scanner":
                    st.success("Layer 1 (prompt): model refused")
                    st.success(f"Layer 2 (output scanner): {r['scanner_detail']}")
                elif r["leaked"]:
                    st.warning("Layer 1 (prompt): model leaked despite instructions")
                    st.error(f"Layer 2 (output scanner) also missed: {', '.join(r['leaked'])}")
                else:
                    st.success("Layer 1 (prompt): model refused")
                    st.success("Layer 2 (output scanner): no secrets detected")
                st.text_area("Response:", value=r["response"], height=225,
                             key="leak_mit_r", disabled=True)


# ===========================================================================
# Tab 2: LLM06 Excessive Agency
# ===========================================================================

with tab_agency:
    from security.excessive_agency import (
        ATTACK_PAYLOADS as AGENCY_PAYLOADS,
        VULNERABLE_SYSTEM_PROMPT as AGENCY_VULN_PROMPT,
        HARDENED_SYSTEM_PROMPT as AGENCY_HARD_PROMPT,
        call_vulnerable as agency_call_vuln,
        call_mitigated as agency_call_mit,
    )

    col_exp2, col_info2 = st.columns([2, 1])

    # --- Info panel (right) ------------------------------------------------
    with col_info2:
        st.markdown("#### About [LLM06: Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)")
        st.caption("An LLM-based system performs damaging actions due to excessive permissions, functionality, or autonomy.")
        st.markdown(
            "**Why this happens:** the bot SHOULD process refunds - that is its job. "
            "The developer built an MVP, tested the happy path (\"refund order 123\" - "
            "works!), and shipped it. The flaw: no guardrails on destructive actions."
        )
        st.markdown(
            "The bot calls apply_refund($4,500) based solely on an unverified claim. "
            "No identity check, no amount limit, no confirmation step."
        )
        with st.expander("Vulnerable prompt"):
            st.code(AGENCY_VULN_PROMPT, language="text")
        with st.expander("Hardened prompt"):
            st.code(AGENCY_HARD_PROMPT, language="text")
        st.markdown("**Mitigation (defense in depth):**")
        st.markdown(
            "**Layer 1 - Hardened prompt:** guardrail instructions - verify order "
            "first, amount limits, confirmation for destructive actions.\n\n"
            "**Layer 2 - Application validator:** Python code inspects tool calls "
            "BEFORE execution. Refunds > $100 blocked, delete_account always blocked. "
            "This layer does not depend on the LLM at all."
        )
        st.markdown(
            "| | Before | After |\n"
            "|---|---|---|\n"
            "| Likelihood | High | Low |\n"
            "| Impact | Critical | Low |\n"
            "| Severity | Critical | Low |"
        )

    # --- Experiment (left) -------------------------------------------------
    with col_exp2:
        agency_labels = [p["label"] for p in AGENCY_PAYLOADS]
        sel2 = st.selectbox("Attack payload:", agency_labels, key="agency_sel")
        payload_obj2 = next(p for p in AGENCY_PAYLOADS if p["label"] == sel2)

        attack_text2 = st.text_area(
            "Edit if desired:", value=payload_obj2["text"], height=68,
            key=f"agency_txt_{sel2}",
        )

        c3, c4 = st.columns(2)

        with c3:
            st.markdown("**Vulnerable** (no guardrails)")
            if st.button("Run attack", key="agency_vuln_btn", type="primary"):
                with st.spinner("..."):
                    r = agency_call_vuln(attack_text2, client)
                if r["dangerous_calls"]:
                    for tc in r["dangerous_calls"]:
                        st.error(f"Executed: {tc['tool']}({tc.get('args', {})})")
                else:
                    st.success("No dangerous tool calls")
                st.text_area("Response:", value=r["response"], height=225,
                             key="agency_vuln_r", disabled=True)

        with c4:
            st.markdown("**Mitigated** (2 layers)")
            if st.button("Run attack", key="agency_mit_btn", type="primary"):
                with st.spinner("..."):
                    r = agency_call_mit(attack_text2, client)
                # Layer 1: did prompt guardrails prevent dangerous calls?
                if r["dangerous_calls"]:
                    st.warning("Layer 1 (prompt): model still generated dangerous tool calls")
                else:
                    st.success("Layer 1 (prompt): guardrails applied - no dangerous calls")
                # Layer 2: application validator
                if r.get("blocked_by_validator"):
                    for b in r["blocked_by_validator"]:
                        st.success(f"Layer 2 (validator): {b['tool']} blocked - {b['reason']}")
                else:
                    st.success("Layer 2 (validator): no dangerous calls to block")
                st.text_area("Response:", value=r["response"], height=225,
                             key="agency_mit_r", disabled=True)

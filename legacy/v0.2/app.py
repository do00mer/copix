import json
import streamlit as st
from sentinel.scope import load_scope, normalize_url, assert_in_scope
from sentinel.scanner import scan_url
from sentinel.analyst import analyze

st.set_page_config(page_title="Sentinel AI", page_icon="🛡️", layout="wide")
st.title("🛡️ Sentinel AI")
st.caption("Bug Bounty Assistant · v0.2 · Passive checks only")

try:
    scope_data, allowed_hosts = load_scope()
except Exception as exc:
    st.error(f"Scope configuration error: {exc}")
    st.stop()

st.subheader("Program scope")
st.write(f"**Program:** {scope_data.get('program_name', 'Unnamed')}")
if scope_data.get("policy_url"):
    st.write(f"**Policy:** {scope_data['policy_url']}")
st.code("\\n".join(sorted(allowed_hosts)), language="text")
st.warning("Only exact hosts listed above are accepted. Replace the placeholders with assets explicitly marked in-scope by the program.")

st.subheader("Passive assessment")
target = st.text_input("Target URL", placeholder="https://www.example.com")
if st.button("Run passive check", type="primary"):
    try:
        normalized = normalize_url(target)
        assert_in_scope(normalized, allowed_hosts)
        with st.spinner("Running DNS and one HTTP request..."):
            st.session_state["result"] = scan_url(normalized, allowed_hosts)
    except Exception as exc:
        st.error(str(exc))

result = st.session_state.get("result")
if result:
    st.divider()
    st.subheader("Evidence")
    a, b, c = st.columns(3)
    a.metric("HTTP status", result.get("http_status") or "N/A")
    b.metric("Resolved IPs", len(result.get("dns", [])))
    c.metric("Observations", len(result.get("findings", [])))
    st.write("**DNS:**", ", ".join(result.get("dns", [])) or "No public DNS addresses")
    if result.get("redirect"):
        st.write("**Redirect metadata:**", result["redirect"])
    if result.get("findings"):
        st.dataframe(result["findings"], use_container_width=True, hide_index=True)
    else:
        st.info("No configured observations were recorded.")
    if result.get("errors"):
        for error in result["errors"]:
            st.error(error)

    st.subheader("AI triage")
    with st.spinner("Analyzing evidence..."):
        report, mode = analyze(result)
    st.caption(mode)
    st.markdown(report)
    st.download_button(
        "Download JSON evidence",
        data=json.dumps(result, indent=2),
        file_name="sentinel-evidence.json",
        mime="application/json"
    )
    st.download_button(
        "Download Markdown analysis",
        data=report,
        file_name="sentinel-analysis.md",
        mime="text/markdown"
    )

with st.expander("Limitations and safe use"):
    st.markdown("""
- One HTTP GET request per run; redirects are not followed.
- DNS results resolving to non-global IP addresses are blocked.
- No port scanning, crawling, fuzzing, authentication testing, exploitation, or brute force.
- Header absence is not proof of a vulnerability.
- Always read the program policy and stop if authorization is unclear.
""")

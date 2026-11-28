import streamlit as st
from datetime import datetime
from typing import List
from utils.report_generator import ReportGenerator


def render_report_downloads(findings: List[dict]):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    gen = ReportGenerator()
    html_report = gen.generate_html(findings)
    md_report = gen.generate_markdown(findings)

    col1, col2 = st.columns(2)
    with col1:
        st.download_button(
            label="Download HTML Report (CVSS v3.1)",
            data=html_report,
            file_name=f"secloop_report_{timestamp}.html",
            mime="text/html",
            use_container_width=True,
        )
    with col2:
        st.download_button(
            label="Download Markdown Report (CVSS v3.1)",
            data=md_report,
            file_name=f"secloop_report_{timestamp}.md",
            mime="text/markdown",
            use_container_width=True,
        )

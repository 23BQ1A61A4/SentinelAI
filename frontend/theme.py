"""
SentinelAI Centralized Theme System — Classic Soft-Pastel Palette
Provides reusable design tokens, CSS styling, and Plotly chart styling helpers.
"""

from typing import Dict, Any

THEME: Dict[str, str] = {
    "sidebar_bg": "#F2EBD8",
    "sidebar_hover": "#E6DDC4",
    "main_bg": "#DCEEF7",
    "card_bg": "#F5EEDC",
    "white_surface": "#FFFFFF",
    "primary_teal": "#287967",
    "primary_teal_hover": "#1E5F50",
    "heading_text": "#263B43",
    "body_text": "#354B53",
    "secondary_text": "#52636A",
    "disabled_text": "#6B8790",
    "border": "#D4DFDA",
    "soft_green": "#A8C9B8",
    "soft_blue": "#A9CCDF",
    "success": "#4F8A70",
    "warning": "#C49A5A",
    "warning_text": "#8A6830",
    "critical": "#B85C5C",
    "informational": "#6B9DB5",
    "info_text": "#2F637D",
}


def score_status_color(score: float, good_threshold: float = 75.0, warn_threshold: float = 50.0) -> str:
    """Returns classic status hex color for percentage scores (higher is better)."""
    if score >= good_threshold:
        return THEME["success"]
    if score >= warn_threshold:
        return THEME["warning"]
    return THEME["critical"]


def risk_status_color(risk_score: float) -> str:
    """Returns classic status hex color for risk scores (lower is better)."""
    if risk_score > 60:
        return THEME["critical"]
    if risk_score > 30:
        return THEME["warning"]
    return THEME["success"]


def get_plotly_base_layout(height: int = 320) -> Dict[str, Any]:
    """Returns consistent clean light-surface Plotly layout defaults."""
    return {
        "paper_bgcolor": THEME["white_surface"],
        "plot_bgcolor": THEME["white_surface"],
        "font": {"color": THEME["heading_text"], "family": "Inter, sans-serif", "size": 12},
        "height": height,
    }


def get_global_css() -> str:
    """Builds centralized CSS stylesheet enforcing the Classic Soft-Pastel palette."""
    t = THEME
    return f"""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

    :root {{
        --sentinel-sidebar-bg: {t["sidebar_bg"]};
        --sentinel-main-bg: {t["main_bg"]};
        --sentinel-card-bg: {t["card_bg"]};
        --sentinel-white: {t["white_surface"]};
        --sentinel-teal: {t["primary_teal"]};
        --sentinel-heading: {t["heading_text"]};
        --sentinel-body: {t["body_text"]};
        --sentinel-muted: {t["secondary_text"]};
        --sentinel-border: {t["border"]};
        --sentinel-soft-green: {t["soft_green"]};
        --sentinel-soft-blue: {t["soft_blue"]};
        --sentinel-success: {t["success"]};
        --sentinel-warning: {t["warning"]};
        --sentinel-critical: {t["critical"]};
        --sentinel-info: {t["informational"]};
    }}

    html, body, [class*="css"] {{
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
        color: {t["body_text"]};
    }}

    .stApp {{
        background-color: {t["main_bg"]};
        color: {t["body_text"]};
    }}

    header[data-testid="stHeader"] {{
        background-color: {t["main_bg"]};
    }}

    /* Headings & Readable Contrast */
    h1, h2, h3, h4, h5, h6, strong, b {{
        color: {t["heading_text"]} !important;
        font-family: 'Inter', sans-serif;
        opacity: 1 !important;
    }}
    p, span, label, div, li {{
        color: {t["body_text"]};
        opacity: 1;
    }}
    .stMarkdown, .stMarkdown p, .stMarkdown li {{
        color: {t["body_text"]} !important;
        opacity: 1 !important;
    }}
    .stCaption, caption, small,
    [data-testid="stCaptionContainer"],
    [data-testid="stCaptionContainer"] p,
    section[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p {{
        color: {t["secondary_text"]} !important;
        opacity: 1 !important;
    }}

    /* Main Container */
    .block-container {{
        padding-top: 1.5rem;
        padding-bottom: 2.5rem;
        max-width: 1380px;
    }}

    /* Warm Cream Sidebar */
    section[data-testid="stSidebar"] {{
        background-color: {t["sidebar_bg"]} !important;
        border-right: 1px solid {t["border"]} !important;
    }}
    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3,
    section[data-testid="stSidebar"] h4,
    section[data-testid="stSidebar"] strong {{
        color: {t["heading_text"]} !important;
    }}
    section[data-testid="stSidebar"] .stButton > button[kind="secondary"] {{
        background-color: transparent !important;
        color: {t["heading_text"]} !important;
        border: 1px solid transparent !important;
        box-shadow: none !important;
        text-align: left !important;
        justify-content: flex-start !important;
        font-weight: 500 !important;
        padding: 0.45rem 0.75rem !important;
        border-radius: 8px !important;
    }}
    section[data-testid="stSidebar"] .stButton > button[kind="secondary"] p,
    section[data-testid="stSidebar"] .stButton > button[kind="secondary"] span {{
        color: {t["heading_text"]} !important;
    }}
    section[data-testid="stSidebar"] .stButton > button[kind="secondary"]:hover {{
        background-color: {t["sidebar_hover"]} !important;
        border-color: {t["border"]} !important;
    }}
    section[data-testid="stSidebar"] .stButton > button[kind="primary"] {{
        background-color: {t["primary_teal"]} !important;
        color: {t["white_surface"]} !important;
        border: 1px solid {t["primary_teal"]} !important;
        box-shadow: 0 2px 6px rgba(40, 121, 103, 0.2) !important;
        text-align: left !important;
        justify-content: flex-start !important;
        font-weight: 600 !important;
        padding: 0.45rem 0.75rem !important;
        border-radius: 8px !important;
    }}
    section[data-testid="stSidebar"] .stButton > button[kind="primary"] p,
    section[data-testid="stSidebar"] .stButton > button[kind="primary"] span {{
        color: {t["white_surface"]} !important;
    }}

    .sidebar-section-label {{
        font-size: 10px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.9px;
        color: {t["secondary_text"]} !important;
        margin: 12px 0 6px 4px;
    }}

    /* Classic Command Banner */
    .hero-banner {{
        background-color: {t["card_bg"]};
        border: 1px solid {t["border"]};
        border-radius: 10px;
        padding: 20px 24px;
        margin-bottom: 20px;
        box-shadow: 0 2px 8px rgba(38, 59, 67, 0.06);
        color: {t["heading_text"]};
    }}

    /* Classic Light-Beige KPI Metric Cards */
    .kpi-card {{
        background-color: {t["card_bg"]};
        border: 1px solid {t["border"]};
        border-top: 3px solid {t["primary_teal"]};
        border-radius: 10px;
        padding: 16px 14px;
        text-align: center;
        box-shadow: 0 2px 8px rgba(38, 59, 67, 0.05);
        transition: border-color 0.2s ease, box-shadow 0.2s ease;
    }}
    .kpi-card:hover {{
        border-color: {t["primary_teal"]};
        box-shadow: 0 4px 12px rgba(38, 59, 67, 0.09);
    }}
    .kpi-value {{
        font-size: 26px;
        font-weight: 700;
        letter-spacing: -0.5px;
        margin: 6px 0 4px 0;
        color: {t["heading_text"]};
        font-family: 'Inter', sans-serif;
    }}
    .kpi-label {{
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.8px;
        color: {t["secondary_text"]} !important;
    }}
    .kpi-sub {{
        font-size: 12px;
        color: {t["body_text"]} !important;
        font-weight: 500;
    }}
    .kpi-pill {{
        display: inline-block;
        margin-top: 4px;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: 600;
        background-color: rgba(40, 121, 103, 0.10);
        color: {t["primary_teal"]} !important;
        border: 1px solid rgba(40, 121, 103, 0.25);
    }}

    /* Classic Content & Chart Surface Cards */
    .glass-card {{
        background-color: {t["card_bg"]};
        border: 1px solid {t["border"]};
        border-radius: 10px;
        padding: 20px;
        margin-bottom: 16px;
        box-shadow: 0 2px 8px rgba(38, 59, 67, 0.05);
        color: {t["body_text"]};
    }}
    .glass-card h1, .glass-card h2, .glass-card h3, .glass-card h4, .glass-card b, .glass-card strong {{
        color: {t["heading_text"]} !important;
        opacity: 1 !important;
    }}
    .glass-card p, .glass-card li {{
        color: {t["body_text"]};
        opacity: 1 !important;
    }}
    .glass-card code {{
        background-color: {t["white_surface"]} !important;
        color: {t["primary_teal"]} !important;
        border: 1px solid {t["border"]} !important;
        padding: 2px 6px !important;
        border-radius: 4px !important;
    }}

    .chart-surface {{
        background-color: {t["white_surface"]};
        border: 1px solid {t["border"]};
        border-radius: 10px;
        padding: 16px 18px 8px 18px;
        margin-bottom: 12px;
        box-shadow: 0 2px 8px rgba(38, 59, 67, 0.05);
    }}

    /* Status Badges & Verdicts */
    .badge-critical {{
        background-color: rgba(184, 92, 92, 0.14);
        color: {t["critical"]} !important;
        padding: 3px 9px;
        border-radius: 5px;
        font-size: 11px;
        font-weight: 700;
        border: 1px solid rgba(184, 92, 92, 0.35);
        display: inline-block;
    }}
    .badge-high {{
        background-color: rgba(196, 154, 90, 0.16);
        color: #8A6830 !important;
        padding: 3px 9px;
        border-radius: 5px;
        font-size: 11px;
        font-weight: 700;
        border: 1px solid rgba(196, 154, 90, 0.45);
        display: inline-block;
    }}
    .badge-medium {{
        background-color: rgba(107, 157, 181, 0.16);
        color: #3D6C84 !important;
        padding: 3px 9px;
        border-radius: 5px;
        font-size: 11px;
        font-weight: 700;
        border: 1px solid rgba(107, 157, 181, 0.4);
        display: inline-block;
    }}
    .badge-low {{
        background-color: rgba(79, 138, 112, 0.15);
        color: {t["success"]} !important;
        padding: 3px 9px;
        border-radius: 5px;
        font-size: 11px;
        font-weight: 700;
        border: 1px solid rgba(79, 138, 112, 0.35);
        display: inline-block;
    }}

    .verdict-box {{
        padding: 5px 12px;
        border-radius: 6px;
        font-weight: 700;
        font-size: 11px;
        letter-spacing: 0.4px;
        text-align: center;
        display: inline-block;
    }}
    .verdict-approved {{
        background-color: rgba(79, 138, 112, 0.15);
        color: {t["success"]} !important;
        border: 1px solid {t["success"]};
    }}
    .verdict-conditional {{
        background-color: rgba(196, 154, 90, 0.18);
        color: #8A6830 !important;
        border: 1px solid {t["warning"]};
    }}
    .verdict-highrisk {{
        background-color: rgba(184, 92, 92, 0.14);
        color: {t["critical"]} !important;
        border: 1px solid {t["critical"]};
    }}
    .verdict-critical {{
        background-color: rgba(184, 92, 92, 0.22);
        color: #8E3B3B !important;
        border: 1px solid {t["critical"]};
    }}

    .status-chip {{
        background-color: {t["white_surface"]};
        color: {t["primary_teal"]} !important;
        font-size: 11px;
        font-weight: 600;
        padding: 4px 10px;
        border-radius: 6px;
        border: 1px solid {t["border"]};
        display: inline-flex;
        align-items: center;
        gap: 6px;
    }}
    .spep-chip {{
        background-color: rgba(169, 204, 223, 0.35);
        color: {t["heading_text"]} !important;
        font-size: 11px;
        font-weight: 600;
        padding: 4px 10px;
        border-radius: 6px;
        border: 1px solid {t["border"]};
        display: inline-flex;
        align-items: center;
        gap: 6px;
    }}

    /* Debate & Certificate Surfaces */
    .debate-card {{
        padding: 16px 20px;
        border-radius: 10px;
        margin-bottom: 12px;
        background-color: {t["white_surface"]};
        border: 1px solid {t["border"]};
        box-shadow: 0 2px 6px rgba(38, 59, 67, 0.05);
        color: {t["body_text"]};
    }}
    .debate-card p, .debate-card li {{
        color: {t["body_text"]} !important;
    }}
    .debate-red {{
        border-left: 4px solid {t["critical"]};
    }}
    .debate-blue {{
        border-left: 4px solid {t["informational"]};
    }}
    .debate-judge {{
        border-left: 4px solid {t["success"]};
    }}

    .cert-frame {{
        background-color: {t["card_bg"]};
        border: 2px solid {t["primary_teal"]};
        border-radius: 12px;
        padding: 28px 24px;
        text-align: center;
        box-shadow: 0 2px 10px rgba(38, 59, 67, 0.08);
        margin-top: 16px;
        color: {t["heading_text"]};
    }}

    /* Global Action Buttons (Muted Teal Green) */
    .stButton > button,
    .stDownloadButton > button,
    div[data-testid="stFormSubmitButton"] > button {{
        background-color: {t["primary_teal"]} !important;
        color: {t["white_surface"]} !important;
        border: 1px solid {t["primary_teal"]} !important;
        border-radius: 8px !important;
        font-weight: 600 !important;
        box-shadow: 0 2px 6px rgba(40, 121, 103, 0.18) !important;
        transition: background-color 0.2s ease, box-shadow 0.2s ease !important;
    }}
    .stButton > button p,
    .stDownloadButton > button p,
    div[data-testid="stFormSubmitButton"] > button p {{
        color: {t["white_surface"]} !important;
    }}
    .stButton > button:hover,
    .stDownloadButton > button:hover,
    div[data-testid="stFormSubmitButton"] > button:hover {{
        background-color: {t["primary_teal_hover"]} !important;
        border-color: {t["primary_teal_hover"]} !important;
        box-shadow: 0 3px 10px rgba(40, 121, 103, 0.25) !important;
    }}

    /* Inputs, Selects & Form Controls */
    label[data-testid="stWidgetLabel"] p {{
        color: {t["heading_text"]} !important;
        font-weight: 600 !important;
        font-size: 13px !important;
    }}
    .stTextInput > div > div > input,
    .stTextArea > div > div > textarea,
    .stSelectbox > div > div,
    .stNumberInput > div > div > input {{
        background-color: {t["white_surface"]} !important;
        color: {t["heading_text"]} !important;
        border: 1px solid {t["border"]} !important;
        border-radius: 8px !important;
    }}
    .stTextInput > div > div > input:focus,
    .stTextArea > div > div > textarea:focus {{
        border-color: {t["primary_teal"]} !important;
        box-shadow: 0 0 0 2px rgba(40, 121, 103, 0.15) !important;
    }}

    /* Expanders & Tabs */
    div[data-testid="stExpander"] {{
        background-color: {t["white_surface"]} !important;
        border: 1px solid {t["border"]} !important;
        border-radius: 8px !important;
    }}
    div[data-testid="stExpander"] details summary,
    div[data-testid="stExpander"] summary {{
        color: {t["heading_text"]} !important;
        font-weight: 600 !important;
    }}

    button[data-baseweb="tab"] {{
        color: {t["secondary_text"]} !important;
        font-weight: 600 !important;
        font-size: 13px !important;
        padding: 8px 14px !important;
    }}
    button[data-baseweb="tab"][aria-selected="true"] {{
        color: {t["primary_teal"]} !important;
        border-bottom: 2px solid {t["primary_teal"]} !important;
        background-color: rgba(40, 121, 103, 0.08) !important;
        border-radius: 6px 6px 0 0 !important;
    }}

    code {{
        font-family: 'JetBrains Mono', monospace;
        font-size: 12px;
        background-color: {t["white_surface"]};
        color: {t["primary_teal"]};
        padding: 2px 6px;
        border-radius: 4px;
        border: 1px solid {t["border"]};
    }}

    /* Native Streamlit Metrics, Alerts, Tables & Form Controls */
    div[data-testid="stMetric"] {{
        background-color: {t["white_surface"]};
        border: 1px solid {t["border"]};
        border-radius: 10px;
        padding: 12px 14px;
        box-shadow: 0 1px 4px rgba(38, 59, 67, 0.04);
    }}
    div[data-testid="stMetricLabel"] p {{
        color: {t["secondary_text"]} !important;
        font-weight: 600 !important;
        opacity: 1 !important;
    }}
    div[data-testid="stMetricValue"] div {{
        color: {t["heading_text"]} !important;
        font-weight: 700 !important;
        opacity: 1 !important;
    }}
    div[data-testid="stAlert"] {{
        background-color: {t["white_surface"]} !important;
        border: 1px solid {t["border"]} !important;
        border-radius: 8px !important;
        color: {t["body_text"]} !important;
    }}
    div[data-testid="stAlert"] p,
    div[data-testid="stAlert"] div {{
        color: {t["body_text"]} !important;
        opacity: 1 !important;
    }}
    div[data-testid="stDataFrame"],
    .stTable table {{
        background-color: {t["white_surface"]};
        border: 1px solid {t["border"]};
        border-radius: 8px;
        color: {t["body_text"]};
    }}
    .stTable th {{
        background-color: {t["card_bg"]} !important;
        color: {t["heading_text"]} !important;
        font-weight: 700 !important;
    }}
    .stTable td {{
        color: {t["body_text"]} !important;
    }}
    .stSelectbox div[data-baseweb="select"] span,
    .stMultiSelect div[data-baseweb="select"] span,
    .stRadio label p,
    .stCheckbox label p,
    div[data-testid="stExpander"] details summary p {{
        color: {t["heading_text"]} !important;
        opacity: 1 !important;
    }}
    :disabled,
    [aria-disabled="true"] {{
        color: {t["disabled_text"]} !important;
    }}

    /* High-Contrast Light Telemetry & Payload Surfaces */
    .telemetry-card {{
        background-color: {t["white_surface"]};
        border: 1px solid {t["border"]};
        border-radius: 8px;
        padding: 12px 14px;
        margin-bottom: 8px;
        box-shadow: 0 1px 4px rgba(38, 59, 67, 0.05);
        color: {t["body_text"]};
    }}
    .payload-box {{
        background-color: {t["white_surface"]};
        border: 1px solid {t["border"]};
        border-radius: 8px;
        padding: 12px 14px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 12.5px;
        color: {t["heading_text"]};
        line-height: 1.5;
        margin-bottom: 12px;
    }}
    .verdict-panel {{
        background-color: {t["card_bg"]};
        border: 2px solid {t["primary_teal"]};
        border-radius: 10px;
        padding: 18px 20px;
        margin-top: 12px;
        color: {t["body_text"]};
        box-shadow: 0 2px 8px rgba(38, 59, 67, 0.06);
    }}
</style>
"""

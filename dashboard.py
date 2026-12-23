from pathlib import Path
import sqlite3

import altair as alt
import pandas as pd
import streamlit as st

DB_PATH = Path(__file__).resolve().parent / "backend" / "data" / "measurements.db"

st.set_page_config(
    page_title="Télémétrie IoT — MQTT vs MQTT+TLS",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="expanded",
)


def inject_light_styles() -> None:
    """Apply crisp light-mode styling and semantic status badges."""
    st.markdown(
        """
        <style>
        /* Force clean light canvas and readable typography */
        .stApp {
            background-color: #F8FAFC;
            color: #0F172A;
        }

        section[data-testid="stSidebar"] {
            background-color: #FFFFFF;
            border-right: 1px solid #E2E8F0;
        }

        .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2.5rem;
            max-width: 1320px;
        }

        /* Hero header card */
        .hero-card {
            background: linear-gradient(135deg, #FFFFFF 0%, #EFF6FF 100%);
            border: 1px solid #DBEAFE;
            border-radius: 16px;
            padding: 1.25rem 1.5rem;
            margin-bottom: 1.25rem;
            box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 1rem;
        }

        .hero-title {
            margin: 0;
            font-size: 1.65rem;
            font-weight: 750;
            color: #0F172A;
            letter-spacing: -0.02em;
        }

        .hero-subtitle {
            margin: 0.35rem 0 0 0;
            font-size: 0.92rem;
            color: #475569;
        }

        .badge-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            align-items: center;
        }

        .pill {
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
            padding: 0.38rem 0.8rem;
            border-radius: 999px;
            font-size: 0.82rem;
            font-weight: 600;
            border: 1px solid transparent;
            white-space: nowrap;
        }

        .pill-live {
            background-color: #ECFDF5;
            color: #047857;
            border-color: #A7F3D0;
        }

        .pill-paused {
            background-color: #F1F5F9;
            color: #475569;
            border-color: #CBD5E1;
        }

        .pill-tls {
            background-color: #EEF2FF;
            color: #1D4ED8;
            border-color: #BFDBFE;
        }

        .pill-plain {
            background-color: #FFF7ED;
            color: #C2410C;
            border-color: #FED7AA;
        }

        /* Elevated KPI metric cards */
        [data-testid="stMetric"] {
            background-color: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 14px;
            padding: 1rem 1.15rem;
            box-shadow: 0 1px 4px rgba(15, 23, 42, 0.04);
        }

        [data-testid="stMetricLabel"] {
            color: #475569;
            font-size: 0.88rem;
            font-weight: 600;
        }

        [data-testid="stMetricValue"] {
            color: #0F172A;
            font-weight: 750;
        }

        /* Section cards & subtle dividers */
        .section-title {
            font-size: 1.08rem;
            font-weight: 700;
            color: #0F172A;
            margin: 0.25rem 0 0.75rem 0;
        }

        .stat-strip {
            background-color: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 12px;
            padding: 0.75rem 1rem;
            color: #334155;
            font-size: 0.88rem;
            margin-bottom: 0.9rem;
            box-shadow: 0 1px 3px rgba(15, 23, 42, 0.03);
        }

        div[data-testid="stDataFrame"] {
            background-color: #FFFFFF;
            border: 1px solid #E2E8F0;
            border-radius: 14px;
            padding: 0.25rem;
            box-shadow: 0 1px 4px rgba(15, 23, 42, 0.04);
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def load_telemetry(
    db_path: Path, limit: int, mode_filter: str
) -> tuple[pd.DataFrame, pd.DataFrame, str | None]:
    """Load latest measurements and global mode counts from SQLite."""
    if not db_path.exists():
        return pd.DataFrame(), pd.DataFrame(), f"Base introuvable : `{db_path.name}`."

    try:
        with sqlite3.connect(db_path, timeout=5) as conn:
            table_exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='measurements'"
            ).fetchone()
            if not table_exists:
                return pd.DataFrame(), pd.DataFrame(), None

            if mode_filter == "Tous":
                df = pd.read_sql_query(
                    "SELECT id, datetime(ts, 'unixepoch', 'localtime') AS timestamp, "
                    "CASE mode WHEN 'tls' THEN 'TLS' ELSE 'SANS_TLS' END AS mode, "
                    "temperature, humidity AS humidite "
                    "FROM measurements ORDER BY id DESC LIMIT ?",
                    conn,
                    params=(limit,),
                )
            else:
                df = pd.read_sql_query(
                    "SELECT id, datetime(ts, 'unixepoch', 'localtime') AS timestamp, "
                    "CASE mode WHEN 'tls' THEN 'TLS' ELSE 'SANS_TLS' END AS mode, "
                    "temperature, humidity AS humidite "
                    "FROM measurements WHERE mode = ? ORDER BY id DESC LIMIT ?",
                    conn,
                    params=("tls" if mode_filter == "TLS" else "clair", limit),
                )

            summary = pd.read_sql_query(
                "SELECT CASE mode WHEN 'tls' THEN 'TLS' ELSE 'SANS_TLS' END AS mode, COUNT(*) AS total FROM measurements GROUP BY mode",
                conn,
            )
        return df, summary, None
    except (sqlite3.Error, pd.errors.DatabaseError) as exc:
        return pd.DataFrame(), pd.DataFrame(), f"Erreur SQLite : {exc}"


def render_header(
    auto_refresh: bool, refresh_sec: int, latest_mode: str | None
) -> None:
    """Render top banner with live refresh status and active security mode."""
    live_badge = (
        f'<span class="pill pill-live">● Temps réel · {refresh_sec}s</span>'
        if auto_refresh
        else '<span class="pill pill-paused">⏸ Rafraîchissement en pause</span>'
    )

    if latest_mode == "TLS":
        mode_badge = '<span class="pill pill-tls">🔒 Canal actif : MQTT + TLS (8883)</span>'
    elif latest_mode:
        mode_badge = (
            f'<span class="pill pill-plain">⚠️ Canal actif : {latest_mode} (1883)</span>'
        )
    else:
        mode_badge = '<span class="pill pill-paused">⏳ En attente de trames</span>'

    st.markdown(
        f"""
        <div class="hero-card">
            <div>
                <h1 class="hero-title">📡 Supervision IoT (DHT11) — MQTT vs MQTT + TLS</h1>
                <p class="hero-subtitle">
                    ESP32 / DHT11 → Broker Mosquitto (1883 / 8883) → Subscriber Python &amp; SQLite → Dashboard Streamlit
                </p>
            </div>
            <div class="badge-row">
                {live_badge}
                {mode_badge}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def format_delta(current: float, previous: float | None, unit: str) -> str | None:
    """Compute signed delta string for KPI cards."""
    if previous is None:
        return None
    diff = current - previous
    return f"{diff:+.1f} {unit}"


def render_kpis(df: pd.DataFrame, total_records: int) -> None:
    """Display the four top-level KPI metrics."""
    latest = df.iloc[0]
    previous = df.iloc[1] if len(df) > 1 else None

    temp_val = float(latest["temperature"])
    hum_val = float(latest["humidite"])
    prev_temp = float(previous["temperature"]) if previous is not None else None
    prev_hum = float(previous["humidite"]) if previous is not None else None

    mode_label = str(latest["mode"])
    mode_display = "TLS (8883)" if mode_label == "TLS" else f"{mode_label} (1883)"

    col1, col2, col3, col4 = st.columns(4)
    col1.metric(
        "🌡️ Température",
        f"{temp_val:.1f} °C",
        delta=format_delta(temp_val, prev_temp, "°C"),
    )
    col2.metric(
        "💧 Humidité",
        f"{hum_val:.1f} %",
        delta=format_delta(hum_val, prev_hum, "%"),
    )
    col3.metric(
        "🔐 Mode actif",
        mode_display,
        delta="Chiffré" if mode_label == "TLS" else "En clair",
        delta_color="normal" if mode_label == "TLS" else "inverse",
    )
    col4.metric(
        "📦 Mesures affichées",
        f"{len(df)} / {total_records}",
        delta=f"ID #{int(latest['id'])}",
        delta_color="off",
    )


def prepare_chart_df(df: pd.DataFrame) -> pd.DataFrame:
    """Return chronological dataframe with parsed timestamps for Altair."""
    chart_df = df.iloc[::-1].copy()
    chart_df["parsed_time"] = pd.to_datetime(chart_df["timestamp"], errors="coerce")
    chart_df = chart_df.dropna(subset=["parsed_time"])
    return chart_df


def build_combined_chart(chart_df: pd.DataFrame) -> alt.Chart:
    """Build combined light-mode line chart for temperature and humidity."""
    melted = chart_df.melt(
        id_vars=["id", "parsed_time", "timestamp", "mode"],
        value_vars=["temperature", "humidite"],
        var_name="Mesure",
        value_name="Valeur",
    )
    melted["Mesure"] = melted["Mesure"].map(
        {"temperature": "Température (°C)", "humidite": "Humidité (%)"}
    )

    color_scale = alt.Scale(
        domain=["Température (°C)", "Humidité (%)"],
        range=["#EA580C", "#0284C7"],
    )

    return (
        alt.Chart(melted)
        .mark_line(point=alt.OverlayMarkDef(size=45), strokeWidth=2.5)
        .encode(
            x=alt.X(
                "parsed_time:T",
                title="Temps",
                axis=alt.Axis(format="%H:%M:%S", labelColor="#475569", titleColor="#334155"),
            ),
            y=alt.Y(
                "Valeur:Q",
                title="Valeur (°C / %)",
                axis=alt.Axis(labelColor="#475569", titleColor="#334155", gridColor="#E2E8F0"),
            ),
            color=alt.Color(
                "Mesure:N",
                scale=color_scale,
                legend=alt.Legend(orient="top", title=None, labelColor="#0F172A"),
            ),
            tooltip=[
                alt.Tooltip("timestamp:N", title="Horodatage"),
                alt.Tooltip("Mesure:N", title="Grandeur"),
                alt.Tooltip("Valeur:Q", title="Valeur", format=".1f"),
                alt.Tooltip("mode:N", title="Mode"),
            ],
        )
        .properties(height=340, background="#FFFFFF")
        .configure_view(stroke="#E2E8F0")
        .interactive()
    )


def build_single_chart(
    chart_df: pd.DataFrame, field: str, title: str, color: str, unit: str
) -> alt.Chart:
    """Build single-metric light-mode area+line chart."""
    return (
        alt.Chart(chart_df)
        .mark_area(
            line={"color": color, "strokeWidth": 2.5},
            color=alt.Gradient(
                gradient="linear",
                stops=[
                    alt.GradientStop(color=color, offset=0),
                    alt.GradientStop(color="#FFFFFF", offset=1),
                ],
                x1=1,
                x2=1,
                y1=0,
                y2=1,
            ),
            opacity=0.22,
        )
        .encode(
            x=alt.X(
                "parsed_time:T",
                title="Temps",
                axis=alt.Axis(format="%H:%M:%S", labelColor="#475569", titleColor="#334155"),
            ),
            y=alt.Y(
                f"{field}:Q",
                title=f"{title} ({unit})",
                scale=alt.Scale(zero=False),
                axis=alt.Axis(labelColor="#475569", titleColor="#334155", gridColor="#E2E8F0"),
            ),
            tooltip=[
                alt.Tooltip("timestamp:N", title="Horodatage"),
                alt.Tooltip(f"{field}:Q", title=title, format=".1f"),
                alt.Tooltip("mode:N", title="Mode"),
            ],
        )
        .properties(height=290, background="#FFFFFF")
        .configure_view(stroke="#E2E8F0")
        .interactive()
    )


def render_charts_section(df: pd.DataFrame, chart_mode: str) -> None:
    """Render statistical summary strip and time-series charts."""
    chart_df = prepare_chart_df(df)
    if chart_df.empty:
        st.warning("Horodatages invalides : impossible de tracer la courbe.")
        return

    t_min, t_avg, t_max = (
        chart_df["temperature"].min(),
        chart_df["temperature"].mean(),
        chart_df["temperature"].max(),
    )
    h_min, h_avg, h_max = (
        chart_df["humidite"].min(),
        chart_df["humidite"].mean(),
        chart_df["humidite"].max(),
    )

    st.markdown(
        f"""
        <div class="stat-strip">
            <strong>Synthèse sur la fenêtre affichée :</strong>
            &nbsp;&nbsp;🌡️ Température : min <b>{t_min:.1f} °C</b> · moy <b>{t_avg:.1f} °C</b> · max <b>{t_max:.1f} °C</b>
            &nbsp;&nbsp;|&nbsp;&nbsp;
            💧 Humidité : min <b>{h_min:.1f} %</b> · moy <b>{h_avg:.1f} %</b> · max <b>{h_max:.1f} %</b>
            &nbsp;&nbsp;|&nbsp;&nbsp;
            🕒 Dernière mesure : <b>{df.iloc[0]['timestamp']}</b>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if chart_mode == "Vue combinée":
        st.altair_chart(build_combined_chart(chart_df), width="stretch", theme=None)
    else:
        left, right = st.columns(2)
        with left:
            st.markdown("**🌡️ Température (°C)**")
            st.altair_chart(
                build_single_chart(
                    chart_df, "temperature", "Température", "#EA580C", "°C"
                ),
                width="stretch",
                theme=None,
            )
        with right:
            st.markdown("**💧 Humidité (%)**")
            st.altair_chart(
                build_single_chart(chart_df, "humidite", "Humidité", "#0284C7", "%"),
                width="stretch",
                theme=None,
            )


def render_table_section(df: pd.DataFrame) -> None:
    """Render the latest measurements table with exact schema columns and CSV export."""
    head_left, head_right = st.columns([3, 1])
    with head_left:
        st.markdown(
            f'<div class="section-title">📋 Historique des {len(df)} dernières mesures</div>',
            unsafe_allow_html=True,
        )
    with head_right:
        csv_bytes = df.to_csv(index=False).encode("utf-8")
        st.download_button(
            "⬇️ Exporter CSV",
            data=csv_bytes,
            file_name="telemetrie_iot.csv",
            mime="text/csv",
            width="stretch",
        )

    st.dataframe(
        df[["id", "timestamp", "mode", "temperature", "humidite"]],
        width="stretch",
        hide_index=True,
        height=360,
        column_config={
            "id": st.column_config.NumberColumn("id", format="%d"),
            "timestamp": st.column_config.TextColumn("timestamp"),
            "mode": st.column_config.TextColumn("mode"),
            "temperature": st.column_config.NumberColumn("temperature", format="%.1f °C"),
            "humidite": st.column_config.NumberColumn("humidite", format="%.1f %%"),
        },
    )


inject_light_styles()

with st.sidebar:
    st.markdown("### ⚙️ Paramètres")
    auto_refresh = st.toggle("Rafraîchissement automatique", value=True)
    refresh_sec = st.select_slider(
        "Intervalle (secondes)",
        options=[2, 3, 5, 10],
        value=3,
        disabled=not auto_refresh,
    )

    st.divider()
    st.markdown("### 🔍 Filtres d'affichage")
    mode_filter = st.segmented_control(
        "Mode MQTT",
        options=["Tous", "TLS", "SANS_TLS"],
        default="Tous",
    )
    if mode_filter is None:
        mode_filter = "Tous"

    limit_rows = st.selectbox(
        "Nombre de dernières valeurs",
        options=[25, 50, 100, 200],
        index=1,
    )
    chart_mode = st.radio(
        "Affichage du graphique",
        options=["Vue combinée", "Vues séparées"],
        index=0,
    )

    st.divider()
    st.markdown("### 🏗️ Chaîne IoT")
    st.caption(
        "• Capteur : ESP32 / ESP8266 + DHT11\n"
        "• Broker : Mosquitto (`1883` / `8883`)\n"
        "• Stockage : SQLite (`telemetrie.db`)\n"
        "• Interface : Streamlit (Light Mode)"
    )

run_interval = f"{refresh_sec}s" if auto_refresh else None


@st.fragment(run_every=run_interval)
def render_live_dashboard() -> None:
    df, summary, error_msg = load_telemetry(DB_PATH, limit_rows, mode_filter)

    if error_msg:
        render_header(auto_refresh, refresh_sec, None)
        st.error(error_msg)
        return

    latest_mode = str(df.iloc[0]["mode"]) if not df.empty else None
    render_header(auto_refresh, refresh_sec, latest_mode)

    if df.empty:
        st.info(
            "📡 En attente de données depuis l'ESP32/ESP8266 + DHT11 "
            "(ou aucune mesure pour ce filtre)."
        )
        return

    total_records = int(summary["total"].sum()) if not summary.empty else len(df)
    render_kpis(df, total_records)

    if not summary.empty:
        tls_count = int(summary.loc[summary["mode"] == "TLS", "total"].sum())
        plain_count = int(summary.loc[summary["mode"] != "TLS", "total"].sum())
        tls_pct = (tls_count / total_records * 100) if total_records else 0.0
        st.caption(
            f"Répartition globale en base : **{tls_count}** mesures `TLS` ({tls_pct:.0f} %) "
            f"· **{plain_count}** mesures non chiffrées (`SANS_TLS`)."
        )

    st.markdown(
        '<div class="section-title">📈 Évolution de la température et de l\'humidité</div>',
        unsafe_allow_html=True,
    )
    render_charts_section(df, chart_mode)

    st.divider()
    render_table_section(df)


render_live_dashboard()

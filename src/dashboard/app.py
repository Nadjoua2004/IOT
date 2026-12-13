"""Phase 9: 7-Page Interactive Streamlit Dashboard backed by MongoDB, Neo4j, Redis & ML outputs."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pandas as pd
import plotly.express as px
import streamlit as st

# Ensure project root is importable when invoked via `streamlit run src/dashboard/app.py`
PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src import config  # noqa: E402

st.set_page_config(
    page_title="IoT-23 Communications Analytics Platform",
    layout="wide",
)

st.sidebar.title("IoT-23 Analytics")
st.sidebar.caption(f"Active DATASET_SIZE: `{config.DATASET_SIZE}`")

page = st.sidebar.radio(
    "Navigate",
    [
        "1. Overview & Data Quality",
        "2. Traffic & Top Talkers (MongoDB)",
        "3. Label Distribution per Scenario",
        "4. Graph Insights (Neo4j)",
        "5. Redis Live Replay & Alerts",
        "6. ML Model Results",
        "7. Scaling Comparison (8 GB vs 20 GB)",
    ],
)


@st.cache_data(ttl=60)
def load_parquet_flows() -> pd.DataFrame:
    p = config.PROCESSED_DIR / "flows.parquet"
    return pd.read_parquet(p) if p.exists() else pd.DataFrame()


def load_json_if_exists(path: Path) -> dict | None:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


df_flows = load_parquet_flows()

# Global Sidebar Filters (Phase 9 MUST: filter by scenario and label)
selected_scenarios = []
selected_labels = []
if not df_flows.empty:
    all_scenarios = sorted(df_flows["scenario_id"].unique().tolist())
    all_labels = sorted(df_flows["label_binary"].unique().tolist())
    selected_scenarios = st.sidebar.multiselect("Filter Scenarios", all_scenarios, default=all_scenarios)
    selected_labels = st.sidebar.multiselect("Filter Binary Labels", all_labels, default=all_labels)
    df_filtered = df_flows[
        df_flows["scenario_id"].isin(selected_scenarios)
        & df_flows["label_binary"].isin(selected_labels)
    ]
else:
    df_filtered = df_flows


# ---------------------------------------------------------------------------
# PAGE 1: Overview & Data Quality
# ---------------------------------------------------------------------------
if page.startswith("1."):
    st.title("1. Overview & Data Quality (Phase 2)")
    qrep = load_json_if_exists(config.REPORTS_DIR / "data_quality_report.json")
    if not qrep:
        st.warning("Run Phase 2 ETL first (`python -m src.ingest.pipeline`).")
    else:
        tot = qrep["totals"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Rows Read", f"{tot['rows_read']:,}")
        c2.metric("Rows Accepted", f"{tot['rows_accepted']:,}")
        c3.metric("Rejection Rate", f"{tot['rejection_rate_pct']:.2f}%")
        c4.metric("Scenarios Processed", str(tot["files_processed"]))

        st.subheader("Per-File Ingestion & Class Balance")
        st.dataframe(pd.DataFrame(qrep["per_file"]), use_container_width=True)

        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("Missing Values (%) per Column")
            miss_df = pd.DataFrame(
                [{"column": k, **v} for k, v in qrep["missing_per_column"].items()]
            )
            fig = px.bar(miss_df, x="column", y="missing_pct", title="Missing Value Percentage")
            st.plotly_chart(fig, use_container_width=True)
        with col_b:
            st.subheader("Detailed Label Distribution")
            dl_df = pd.DataFrame(
                [{"label": k, "count": v} for k, v in qrep["detailed_label_counts"].items()]
            )
            fig2 = px.pie(dl_df, names="label", values="count", title="Accepted Flows by Detailed Label")
            st.plotly_chart(fig2, use_container_width=True)


# ---------------------------------------------------------------------------
# PAGE 2: Traffic Over Time & Top Talkers / Ports (MongoDB)
# ---------------------------------------------------------------------------
elif page.startswith("2."):
    st.title("2. Traffic Over Time & Top Talkers / Ports (MongoDB — Phase 3)")
    mongo_live = False
    try:
        from pymongo import MongoClient

        mc = MongoClient(config.MONGO_URI, serverSelectionTimeoutMS=2000)
        mc.admin.command("ping")
        db = mc[config.MONGO_DB]
        if db["flows"].count_documents({}) > 0:
            mongo_live = True
            match_stage = {
                "$match": {
                    "meta.scenario": {"$in": selected_scenarios},
                    "label.binary": {"$in": selected_labels},
                }
            }
            top_talkers = list(
                db["flows"].aggregate(
                    [
                        match_stage,
                        {"$group": {"_id": "$src.ip", "flows": {"$sum": 1}, "bytes": {"$sum": {"$ifNull": ["$stats.orig_ip_bytes", 0]}}}},
                        {"$sort": {"flows": -1}},
                        {"$limit": 10},
                    ]
                )
            )
            top_ports = list(
                db["flows"].aggregate(
                    [
                        match_stage,
                        {"$group": {"_id": "$dst.port", "flows": {"$sum": 1}}},
                        {"$sort": {"flows": -1}},
                        {"$limit": 15},
                    ]
                )
            )
            per_min = list(
                db["flows"].aggregate(
                    [
                        match_stage,
                        {"$group": {"_id": {"$dateTrunc": {"date": "$ts", "unit": "minute"}}, "flows": {"$sum": 1}}},
                        {"$sort": {"_id": 1}},
                        {"$limit": 200},
                    ]
                )
            )
            st.success(f"Connected live to MongoDB database `{config.MONGO_DB}`.")
            c1, c2 = st.columns(2)
            with c1:
                st.subheader("Top Source IPs (Live MongoDB Aggregation)")
                if top_talkers:
                    tt_df = pd.DataFrame(top_talkers).rename(columns={"_id": "src_ip"})
                    st.plotly_chart(px.bar(tt_df, x="src_ip", y="flows"), use_container_width=True)
            with c2:
                st.subheader("Top Destination Ports (Live MongoDB Aggregation)")
                if top_ports:
                    tp_df = pd.DataFrame(top_ports).rename(columns={"_id": "dst_port"})
                    tp_df["dst_port"] = tp_df["dst_port"].astype(str)
                    st.plotly_chart(px.bar(tp_df, x="dst_port", y="flows"), use_container_width=True)

            st.subheader("Traffic Volume per Minute")
            if per_min:
                pm_df = pd.DataFrame(per_min).rename(columns={"_id": "minute"})
                st.plotly_chart(px.line(pm_df, x="minute", y="flows"), use_container_width=True)
        mc.close()
    except Exception as exc:  # noqa: BLE001
        st.info(f"MongoDB not reachable right now ({exc}). Start Docker (`docker compose up -d`) and run `python -m src.mongo.load` for live queries.")

    explain_csv = config.REPORTS_DIR / "mongo_explain_benchmarks.csv"
    if explain_csv.exists():
        st.subheader("MongoDB explain() Benchmark: Without vs With Indexes")
        st.dataframe(pd.read_csv(explain_csv), use_container_width=True)
    elif not mongo_live and not df_filtered.empty:
        st.caption("Showing Parquet fallback preview until MongoDB is started:")
        st.bar_chart(df_filtered["dst_port"].value_counts().head(10))


# ---------------------------------------------------------------------------
# PAGE 3: Label Distribution per Scenario
# ---------------------------------------------------------------------------
elif page.startswith("3."):
    st.title("3. Label Distribution per Scenario")
    if df_filtered.empty:
        st.warning("No flows available for the selected filters.")
    else:
        grp_bin = df_filtered.groupby(["scenario_id", "label_binary"]).size().reset_index(name="flows")
        st.plotly_chart(
            px.bar(grp_bin, x="scenario_id", y="flows", color="label_binary", barmode="group", title="Benign vs Malicious per Scenario"),
            use_container_width=True,
        )
        grp_det = df_filtered.groupby(["scenario_id", "label_detailed"]).size().reset_index(name="flows")
        st.plotly_chart(
            px.bar(grp_det, x="scenario_id", y="flows", color="label_detailed", title="Detailed Attack Labels per Scenario"),
            use_container_width=True,
        )


# ---------------------------------------------------------------------------
# PAGE 4: Graph Insights (Neo4j)
# ---------------------------------------------------------------------------
elif page.startswith("4."):
    st.title("4. Communication Graph Insights (Neo4j — Phase 4)")
    try:
        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD))
        driver.verify_connectivity()
        with driver.session() as session:
            nodes = session.run("MATCH (h:Host) RETURN count(h) AS c").single()["c"]
            edges = session.run("MATCH ()-[r:CONNECTED_TO]->() RETURN count(r) AS c").single()["c"]
            fanout = [
                r.data()
                for r in session.run(
                    """
                    MATCH (h:Host)-[r:CONNECTED_TO]->(dst:Host)
                    WHERE r.scenario IN $scens
                    RETURN h.ip AS src_ip, count(DISTINCT dst) AS distinct_targets,
                           sum(r.flows) AS total_flows, sum(r.malicious_flows) AS malicious_flows
                    ORDER BY distinct_targets DESC LIMIT 15
                    """,
                    scens=selected_scenarios,
                )
            ]
        driver.close()
        st.success(f"Connected live to Neo4j: **{nodes:,} Host nodes** and **{edges:,} aggregated CONNECTED_TO edges**.")
        if fanout:
            st.subheader("Highest Fan-Out Hosts (Scan / Botnet Candidates)")
            st.dataframe(pd.DataFrame(fanout), use_container_width=True)
    except Exception as exc:  # noqa: BLE001
        st.info(f"Neo4j not reachable right now ({exc}). Start Docker and run `python -m src.graph.load` & `python -m src.graph.gds`.")

    gds_csv = config.PROCESSED_DIR / "host_graph_features.csv"
    if gds_csv.exists():
        st.subheader("Exported GDS Features (Degree, PageRank, Louvain Communities)")
        gdf = pd.read_csv(gds_csv)
        st.dataframe(gdf.head(25), use_container_width=True)
        st.plotly_chart(
            px.scatter(gdf.head(50), x="out_degree", y="pagerank", size="distinct_peers", color="community_id", hover_name="ip", title="Host Topology: Out-Degree vs PageRank"),
            use_container_width=True,
        )


# ---------------------------------------------------------------------------
# PAGE 5: Redis Live Replay & Alerts
# ---------------------------------------------------------------------------
elif page.startswith("5."):
    st.title("5. Redis Counters, Sliding Windows & Alerts (Phase 5)")
    try:
        import redis
        from src.redis.keys import key_alerts, key_stream

        rc = redis.Redis(
            host=config.REDIS_HOST,
            port=config.REDIS_PORT,
            password=config.REDIS_PASSWORD,
            decode_responses=True,
            socket_connect_timeout=2,
        )
        rc.ping()
        slen = rc.xlen(key_stream())
        raw_alerts = rc.lrange(key_alerts(), -50, -1)
        mem = rc.info("memory").get("used_memory_human", "0B")
        st.success(f"Connected live to Redis | Stream length: **{slen:,}** | Memory: **{mem}** | Recent alerts: **{len(raw_alerts)}**")
        if raw_alerts:
            st.subheader("Recent Live Alerts from Redis")
            st.dataframe(pd.DataFrame([json.loads(a) for a in raw_alerts]), use_container_width=True)
    except Exception as exc:  # noqa: BLE001
        st.info(f"Redis not reachable right now ({exc}). Start Docker and run `python -m src.redis.consumer`.")

    rmet = load_json_if_exists(config.REPORTS_DIR / "redis_metrics.json")
    if rmet:
        st.subheader("Recorded Replay Throughput & Alert Rule Precision / Recall")
        c1, c2, c3 = st.columns(3)
        c1.metric("Produced (events/s)", f"{rmet['producer']['events_per_sec_produced']:,.0f}")
        c2.metric("Consumed (events/s)", f"{rmet['consumer']['events_per_sec_consumed']:,.0f}")
        c3.metric("Combined Alert F1", f"{rmet['consumer']['alert_scores']['combined']['f1']:.4f}")
        st.dataframe(pd.DataFrame(rmet["consumer"]["alert_scores"]).T, use_container_width=True)


# ---------------------------------------------------------------------------
# PAGE 6: ML Model Results
# ---------------------------------------------------------------------------
elif page.startswith("6."):
    st.title("6. Machine Learning Results: Random Forest, XGBoost & LightGBM (Phase 6)")

    # --- Section 1: Active dataset report (default: sample — RF & XGBoost) ---
    ml_rep = load_json_if_exists(config.REPORTS_DIR / "ml_metrics.json")
    if not ml_rep:
        st.warning("Run Phase 6 training first (`python -m src.ml.train`).")
    else:
        st.header(f"Baseline, Random Forest & XGBoost (`{ml_rep.get('dataset_size', config.DATASET_SIZE)}`)")
        st.info(
            f"**Honest Split:** `{ml_rep['split']['strategy']}` — "
            f"Train: `{ml_rep['split']['train_rows']:,}` rows ({ml_rep['split']['train_scenarios']}) | "
            f"Test: `{ml_rep['split']['test_rows']:,}` rows ({ml_rep['split']['test_scenarios']})"
        )
        mdf = pd.DataFrame(ml_rep["binary_models"])
        st.dataframe(mdf.drop(columns=["confusion_matrix"]), use_container_width=True)

        model_names = [r["model"] for r in ml_rep["binary_models"]]
        default_idx = model_names.index("RandomForest") if "RandomForest" in model_names else 0
        selected_model = st.selectbox(
            "Inspect Confusion Matrix & Feature Importances (Sample Models)",
            model_names,
            index=default_idx,
            key="sample_model_select",
        )

        c1, c2 = st.columns(2)
        with c1:
            st.subheader(f"Confusion Matrix ({selected_model})")
            model_row = next(r for r in ml_rep["binary_models"] if r["model"] == selected_model)
            cm = model_row["confusion_matrix"]
            fig_cm = px.imshow(
                cm,
                text_auto=True,
                x=["Pred Benign", "Pred Malicious"],
                y=["True Benign", "True Malicious"],
                title=f"{selected_model} Confusion Matrix",
            )
            st.plotly_chart(fig_cm, use_container_width=True)
        with c2:
            st.subheader(f"Top Feature Importances ({selected_model})")
            fi_df = pd.DataFrame(ml_rep.get("feature_importances", {}).get(selected_model, []))
            if not fi_df.empty:
                st.plotly_chart(
                    px.bar(fi_df.sort_values("importance"), x="importance", y="feature", orientation="h"),
                    use_container_width=True,
                )
            else:
                st.info(f"No feature importances recorded for `{selected_model}`.")

    # --- Section 2: Additional 20 GB Large-Tier LightGBM Results ---
    large_dir = config.PROJECT_ROOT / "reports" / "20gb"
    lgbm_rep = load_json_if_exists(large_dir / "ml_metrics.json") if large_dir != config.REPORTS_DIR else None
    if lgbm_rep:
        st.divider()
        st.header("LightGBM Results — 20 GB Large Tier (353,111 rows, 23 scenarios)")
        st.info(
            f"**Honest Split (`{lgbm_rep.get('dataset_size', '20gb')}`):** `{lgbm_rep['split']['strategy']}` — "
            f"Train: `{lgbm_rep['split']['train_rows']:,}` rows ({len(lgbm_rep['split']['train_scenarios'])} scenarios) | "
            f"Test: `{lgbm_rep['split']['test_rows']:,}` rows ({lgbm_rep['split']['test_scenarios']})"
        )
        lgbm_df = pd.DataFrame(lgbm_rep["binary_models"])
        st.dataframe(lgbm_df.drop(columns=["confusion_matrix"]), use_container_width=True)

        lgbm_models = [r["model"] for r in lgbm_rep["binary_models"]]
        lgbm_selected = (
            st.selectbox(
                "Inspect Confusion Matrix & Feature Importances (20 GB Tier)",
                lgbm_models,
                index=0,
                key="large_model_select",
            )
            if len(lgbm_models) > 1
            else lgbm_models[0]
        )

        lc1, lc2 = st.columns(2)
        with lc1:
            st.subheader(f"Confusion Matrix ({lgbm_selected})")
            l_row = next(r for r in lgbm_rep["binary_models"] if r["model"] == lgbm_selected)
            fig_lcm = px.imshow(
                l_row["confusion_matrix"],
                text_auto=True,
                x=["Pred Benign", "Pred Malicious"],
                y=["True Benign", "True Malicious"],
                title=f"{lgbm_selected} Confusion Matrix (20 GB)",
            )
            st.plotly_chart(fig_lcm, use_container_width=True)
        with lc2:
            st.subheader(f"Top Feature Importances ({lgbm_selected})")
            lfi_df = pd.DataFrame(lgbm_rep.get("feature_importances", {}).get(lgbm_selected, []))
            if not lfi_df.empty:
                st.plotly_chart(
                    px.bar(lfi_df.sort_values("importance"), x="importance", y="feature", orientation="h"),
                    use_container_width=True,
                )

        plots_dir = large_dir / "plots"
        if plots_dir.exists():
            for plot_path in sorted(plots_dir.glob("*.png")):
                st.image(str(plot_path), caption=plot_path.name, use_column_width=True)


# ---------------------------------------------------------------------------
# PAGE 7: 8 GB vs 20 GB / Scaling Comparison
# ---------------------------------------------------------------------------
elif page.startswith("7."):
    st.title("7. Scaling Study & Learning Curve (Phase 7)")
    lc_csv = config.REPORTS_DIR / "learning_curve.csv"
    if not lc_csv.exists():
        st.warning("Run Phase 7 scaling study first (`python -m src.ml.scaling_study`).")
    else:
        lc_df = pd.read_csv(lc_csv)
        st.subheader("Learning Curve: Macro F1 vs Training Volume (3-Seed Mean ± Std)")
        fig = px.line(
            lc_df,
            x="train_rows",
            y="f1_macro_mean",
            error_y="f1_macro_std",
            color="model",
            markers=True,
            title="Macro F1 on Fixed Held-Out Scenario Test Set",
        )
        st.plotly_chart(fig, use_container_width=True)
        st.dataframe(lc_df, use_container_width=True)

    bench_csv = config.REPORTS_DIR / "benchmarks.csv"
    if bench_csv.exists():
        st.subheader("Infrastructure Benchmarks (`benchmarks.csv`)")
        st.dataframe(pd.read_csv(bench_csv), use_container_width=True)

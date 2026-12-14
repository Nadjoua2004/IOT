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
            px.bar(grp_bin, x="scenario_id", y="flows", color="label_binary", barmode="group", title="Benign vs Malicious per Scenario (Active Dataset)"),
            use_container_width=True,
        )
        grp_det = df_filtered.groupby(["scenario_id", "label_detailed"]).size().reset_index(name="flows")
        st.plotly_chart(
            px.bar(grp_det, x="scenario_id", y="flows", color="label_detailed", title="Detailed Attack Labels per Scenario (Active Dataset)"),
            use_container_width=True,
        )

    p7_ext = load_json_if_exists(config.PROJECT_ROOT / "docs" / "phase7_extraction_summary.json")
    if p7_ext:
        st.subheader("Full 23-Scenario Data Richness: 8 GB Tier (10 Scenarios) vs 20 GB Tier (All 23 Scenarios)")
        s_lbls = p7_ext["small_tier"]["labels"]
        l_lbls = p7_ext["large_tier"]["labels"]
        rich_rows = []
        for lbl in sorted(set(s_lbls) | set(l_lbls), key=lambda k: l_lbls.get(k, 0), reverse=True):
            rich_rows.append(
                {
                    "Detailed Label": lbl,
                    "8 GB Tier (10 scenarios)": s_lbls.get(lbl, 0),
                    "20 GB Tier (23 scenarios)": l_lbls.get(lbl, 0),
                    "Missing in 8 GB Tier": "YES" if lbl not in s_lbls else "No",
                }
            )
        st.dataframe(pd.DataFrame(rich_rows), use_container_width=True)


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

    neo_q = load_json_if_exists(config.REPORTS_DIR / "neo4j_query_results.json")
    if neo_q:
        st.subheader("8 Cypher Query Results & Latencies")
        q_pick = st.selectbox("Select Cypher Query", sorted(neo_q["results"].keys()))
        st.caption(f"Execution time: `{neo_q['timings_ms'].get(q_pick, 0)} ms`")
        q_rows = neo_q["results"].get(q_pick, [])
        if q_rows:
            st.dataframe(pd.DataFrame(q_rows), use_container_width=True)
        else:
            st.info("0 matching rows on this sample subset (expected for sparse cross-scenario paths).")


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

    ml_rep = load_json_if_exists(config.REPORTS_DIR / "ml_metrics.json")
    large_dir = config.PROJECT_ROOT / "reports" / "20gb"
    lgbm_rep = load_json_if_exists(large_dir / "ml_metrics.json") if large_dir != config.REPORTS_DIR else None

    if not ml_rep and not lgbm_rep:
        st.warning("Run Phase 6 training first (`python -m src.ml.train`).")
    else:
        combined_models = []
        combined_fi = {}
        model_meta = {}

        if ml_rep:
            sample_label = ml_rep.get("dataset_size", config.DATASET_SIZE)
            st.info(
                f"**Honest Split (`{sample_label}`):** `{ml_rep['split']['strategy']}` — "
                f"Train: `{ml_rep['split']['train_rows']:,}` rows ({ml_rep['split']['train_scenarios']}) | "
                f"Test: `{ml_rep['split']['test_rows']:,}` rows ({ml_rep['split']['test_scenarios']})"
            )
            for row in ml_rep["binary_models"]:
                combined_models.append({"dataset": sample_label, **row})
                model_meta[row["model"]] = {"dataset": sample_label, "plots_dir": config.REPORTS_DIR / "plots"}
            combined_fi.update(ml_rep.get("feature_importances", {}))

        if lgbm_rep:
            large_label = lgbm_rep.get("dataset_size", "20gb")
            st.info(
                f"**Honest Split (`{large_label}`):** `{lgbm_rep['split']['strategy']}` — "
                f"Train: `{lgbm_rep['split']['train_rows']:,}` rows ({len(lgbm_rep['split']['train_scenarios'])} scenarios) | "
                f"Test: `{lgbm_rep['split']['test_rows']:,}` rows ({lgbm_rep['split']['test_scenarios']})"
            )
            for row in lgbm_rep["binary_models"]:
                combined_models.append({"dataset": large_label, **row})
                model_meta[row["model"]] = {"dataset": large_label, "plots_dir": large_dir / "plots"}
            combined_fi.update(lgbm_rep.get("feature_importances", {}))

        mdf = pd.DataFrame(combined_models)
        st.dataframe(mdf.drop(columns=["confusion_matrix"]), use_container_width=True)

        model_names = [r["model"] for r in combined_models]
        default_idx = model_names.index("LightGBM") if "LightGBM" in model_names else 0
        selected_model = st.selectbox(
            "Inspect Confusion Matrix & Feature Importances",
            model_names,
            index=default_idx,
            key="unified_model_select",
        )

        c1, c2 = st.columns(2)
        with c1:
            st.subheader(f"Confusion Matrix ({selected_model})")
            model_row = next(r for r in combined_models if r["model"] == selected_model)
            cm = model_row["confusion_matrix"]
            fig_cm = px.imshow(
                cm,
                text_auto=True,
                x=["Pred Benign", "Pred Malicious"],
                y=["True Benign", "True Malicious"],
                title=f"{selected_model} Confusion Matrix ({model_meta[selected_model]['dataset']})",
            )
            st.plotly_chart(fig_cm, use_container_width=True)
        with c2:
            st.subheader(f"Top Feature Importances ({selected_model})")
            fi_df = pd.DataFrame(combined_fi.get(selected_model, []))
            if not fi_df.empty:
                st.plotly_chart(
                    px.bar(fi_df.sort_values("importance"), x="importance", y="feature", orientation="h"),
                    use_container_width=True,
                )
            else:
                st.info(f"No feature importances recorded for `{selected_model}`.")

        plots_dir = model_meta[selected_model]["plots_dir"]
        if plots_dir.exists():
            plot_files = sorted(plots_dir.glob("*.png"))
            if plot_files:
                st.subheader(f"Evaluation Plots ({selected_model})")
                for plot_path in plot_files:
                    st.image(str(plot_path), caption=plot_path.name, use_column_width=True)


# ---------------------------------------------------------------------------
# PAGE 7: 8 GB vs 20 GB / Scaling Comparison
# ---------------------------------------------------------------------------
elif page.startswith("7."):
    st.title("7. Scaling Study & Learning Curve (Phase 7: 8 GB vs 20 GB Tier)")

    p7_dir = config.PROJECT_ROOT / "reports" / "phase7"
    comp_csv = p7_dir / "comparison_table.csv"
    if comp_csv.exists():
        st.subheader("Comparison Table: 8 GB Tier (10 Scenarios) vs 20 GB Tier (All 23 Scenarios)")
        st.dataframe(pd.read_csv(comp_csv), use_container_width=True)

    lc_csv = p7_dir / "learning_curve.csv"
    if not lc_csv.exists():
        lc_csv = config.REPORTS_DIR / "learning_curve.csv"

    if not lc_csv.exists():
        st.warning("Run Phase 7 comparison (`python -m src.ml.phase7_compare`) or scaling study (`python -m src.ml.scaling_study`) first.")
    else:
        lc_df = pd.read_csv(lc_csv)
        st.subheader("Learning Curves vs Training Volume (3-Seed Mean +/- Std on Fixed Test Set)")
        c1, c2 = st.columns(2)
        with c1:
            fig_pr = px.line(
                lc_df,
                x="train_rows",
                y="pr_auc_mean",
                error_y="pr_auc_std",
                color="model",
                markers=True,
                title="PR-AUC vs Training Rows",
            )
            st.plotly_chart(fig_pr, use_container_width=True)
        with c2:
            fig_f1 = px.line(
                lc_df,
                x="train_rows",
                y="f1_macro_mean",
                error_y="f1_macro_std",
                color="model",
                markers=True,
                title="Macro F1 (@0.5) vs Training Rows",
            )
            st.plotly_chart(fig_f1, use_container_width=True)
        st.dataframe(lc_df, use_container_width=True)

    bench_csv = config.REPORTS_DIR / "benchmarks.csv"
    if bench_csv.exists():
        st.subheader("Sample Infrastructure Benchmarks (`benchmarks.csv`)")
        st.dataframe(pd.read_csv(bench_csv), use_container_width=True)

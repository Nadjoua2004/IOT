"""One-command reproducible pipeline runner (Phase 8)."""

from __future__ import annotations

import argparse

from src import config
from src.benchmark import run_benchmarks
from src.export import export_all
from src.ingest.pipeline import run_etl
from src.ml.scaling_study import run_learning_curve_study
from src.ml.train import train_and_evaluate
from src.utils.logging_utils import get_logger

logger = get_logger("pipeline.run_all")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the full IoT-23 analytics pipeline end-to-end.")
    parser.add_argument(
        "--skip-docker",
        action="store_true",
        help="Run only offline stages (ETL, ML, scaling study, exports) without MongoDB/Neo4j/Redis.",
    )
    args = parser.parse_args()

    logger.info("Starting full pipeline for DATASET_SIZE=%s", config.DATASET_SIZE)
    config.ensure_output_dirs()

    # Phase 2: ETL
    run_etl()

    if not args.skip_docker:
        # Phase 3: MongoDB
        from src.mongo.build_hosts import build_hosts_collection
        from src.mongo.load import load_to_mongodb
        from src.mongo.queries import run_queries_and_explain_benchmark

        load_to_mongodb(clean_first=True)
        build_hosts_collection()
        run_queries_and_explain_benchmark()

        # Phase 4: Neo4j
        from src.graph.gds import run_gds_and_export_features
        from src.graph.load import load_graph_to_neo4j
        from src.graph.queries import run_cypher_queries

        load_graph_to_neo4j(clean_first=True)
        run_cypher_queries()
        run_gds_and_export_features()

        # Phase 5: Redis
        from src.redis.consumer import run_redis_pipeline

        run_redis_pipeline()

    # Phase 6 & 7: ML + Learning Curve
    train_and_evaluate()
    run_learning_curve_study()

    # Phase 8 & 10: Benchmarks + Exports
    run_benchmarks(include_docker=not args.skip_docker)
    export_all()

    logger.info("Full pipeline complete for DATASET_SIZE=%s!", config.DATASET_SIZE)


if __name__ == "__main__":
    main()

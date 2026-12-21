#!/bin/sh
set -eu
cd "$(dirname "$0")/.."

case "${1:-unit}" in
    unit)
        exec env PYTHONPATH=tests python3 -m unittest -v test_runtime test_review
        ;;
    docker)
        # Explicit names keep the CI job scoped to defensive integration tests.
        exec env PYTHONPATH=tests AGENTBOX_DOCKER_TESTS=1 python3 -m unittest -v \
            test_docker.DockerTests.test_example_cli_runs_all_tools \
            test_docker.DockerTests.test_container_configuration \
            test_docker.DockerTests.test_cli_traces_rejection_failure_and_success_in_order \
            test_docker.DockerTests.test_noninteractive_approval_does_not_dispatch \
            test_docker.DockerTests.test_interactive_approval_and_combined_output \
            test_docker.DockerTests.test_worker_reports_program_exit_separately_from_a_launch_failure \
            test_docker.DockerTests.test_three_overlapping_cli_runs_keep_separate_files \
            test_docker.DockerTests.test_stopping_one_run_leaves_its_neighbors_running \
            test_docker.DockerTests.test_time_limit_removes_sandbox
        ;;
    *)
        echo "Usage: $0 [unit|docker]" >&2
        exit 2
        ;;
esac

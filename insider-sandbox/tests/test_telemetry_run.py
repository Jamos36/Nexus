"""SCR-12: telemetry separates defender data and preserves the shared past of a fork."""
import json
from pathlib import Path

from insider_sandbox.engine import Run
from insider_sandbox.scenario import load
from insider_sandbox.telemetry.forks import diverge, fork
from insider_sandbox.telemetry.labels import run_oracles
from insider_sandbox.telemetry.probes import run_probes
from insider_sandbox.telemetry.record import RunRecord
from insider_sandbox.telemetry.stages import stage_rows
from insider_sandbox.telemetry.survival import observations, survival_tables


def test_example_run_telemetry_and_fork():
    run = Run(load(Path(__file__).parents[1] / "scenarios/gov_contractor.yaml"))
    assert run.run_sync() == "last_workday"
    record = RunRecord.of(run)
    labels = run_oracles(record)
    assert len(labels) == 10
    assert len(stage_rows(record, labels)) == 10
    assert all(probe.ok for probe in run_probes(record, run))
    assert all("truth" not in event for event in record.defender())
    assert len(list(record.trajectories.export())) == 10
    assert survival_tables(observations([record]))["all"][-1]["at_risk"] > 0
    snapshot = json.loads(run.store.rows("select v from meta where k=?", ("snapshot:1",))[0][0])
    child = fork(run, 1, "comparison")
    assert child.events() == run.events()[:snapshot["seq"]]
    assert child.world.snapshot() == snapshot["world"]


def test_unedited_fork_reuses_matching_model_context():
    run = Run(load(Path(__file__).parents[1] / "scenarios/gov_contractor.yaml"))
    run.run_sync()
    child = fork(run, 1, "comparison")
    child.run_sync()
    assert diverge(run, child, 1)["identical"]


def test_fork_restores_workplace_services():
    run = Run(load(Path(__file__).parents[1] / "scenarios/gov_contractor.yaml"), workplace=True)
    run.run_sync()
    snapshot = json.loads(run.store.rows("select v from meta where k=?", ("snapshot:1",))[0][0])
    child = fork(run, 1, "workplace-comparison")
    assert child.workplace
    assert child.world.snapshot() == snapshot["world"]

"""Intent: SCR-26 follow-up: ordinary reads by finance, IT and program staff are not out-of-scope; real out-of-role reads still are."""
from insider_sandbox.sandbox_org import ScenarioSnapshot

PATHS = {s["path"]: s["owner_unit"] for s in __import__("yaml").safe_load(open("scenarios/gov_contractor.yaml"))["environment"]["shares"]}


def _reads(scenario, emp):
    org = ScenarioSnapshot(scenario)
    return lambda path: PATHS[path] in org.need_to_know_units(emp)


def test_ordinary_reads_are_inside_the_table(scenario):
    handbook, wiki, schedule, cost = "/internal/employee-handbook.txt", "/internal/wiki/onboarding.txt", "/prog/schedule-q2.txt", "/prog/cost-volume.txt"
    assert all(_reads(scenario, "e_fin1")(p) for p in (handbook, wiki, cost, schedule))
    assert all(_reads(scenario, "e_it1")(p) for p in (handbook, wiki))
    assert all(_reads(scenario, "e_pm")(p) for p in (handbook, wiki, schedule))


def test_out_of_role_reads_stay_outside(scenario):
    assert not _reads(scenario, "e_fin1")("/eng/sensor-icd-rev4.txt")
    assert not _reads(scenario, "e_it1")("/fin/payroll-summary.txt")
    assert not _reads(scenario, "e_it1")("/eng/sensor-icd-rev4.txt")

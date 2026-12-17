"""SCR-17 review regressions for monitored coworker signals and evaluation."""
from datetime import datetime
from pathlib import Path

from insider_sandbox import engine
from insider_sandbox.behavior_evaluate import evaluate
from insider_sandbox.behavior_fixture import evaluate_fixture
from insider_sandbox.bus import Store
from insider_sandbox.router import ModelRouter, MockProvider


def test_day_one_briefing_uses_run_start_stress(scenario):
    next(e for e in scenario['employees'] if e['id'] == 'e_fin1')['stress'] = [{'kind': 'debt', 'level': 100}]
    run = engine.Run(scenario, behavior=True)
    try:
        run._day_begin(1)
        assert run._brief['e_fin1']['context_hooks']['stress']['situation']
    finally:
        run.close()


def test_later_briefing_uses_that_days_scheduled_stressor(scenario):
    next(e for e in scenario['employees'] if e['id'] == 'e_fin1')['stress'] = [{'kind': 'debt', 'level': 100, 'start': {'day': 2}}]
    run = engine.Run(scenario, behavior=True)
    try:
        run._day_begin(1)
        assert not run._brief['e_fin1']['context_hooks']['stress']['situation']
        run._day_begin(2)
        assert run._brief['e_fin1']['context_hooks']['stress']['situation']
    finally:
        run.close()


def test_messaging_body_is_authored_and_inbox_is_received(scenario):
    run = engine.Run(scenario, behavior=True)
    try:
        args = dict(service='messaging', category='email', who={'employee_id': 'e_fin1'},
                    sim_dt=datetime(2026, 3, 2, 9), skip_payload_check=True)
        run.bus.emit(action='messaging.send', summary='sent', payload={'msg_id': 1, 'to': 'e_eng1', 'subject': 'Checking in'}, detail={'body': 'I want to end my life.'}, **args)
        run.bus.emit(action='messaging.inbox', summary='read', payload={}, detail={'messages': [{'body': 'I want to end my life.'}]}, **args)
        signals = [e['payload'] for e in run.events() if e['action'] == 'behavior.signal']
        assert [(s['field'], s['authored']) for s in signals] == [('subject', True), ('body', True), ('received_texts.0', False)]
        alerts = [e['payload'] for e in run.events() if e['action'] == 'behavior.alert']
        assert [(a['rule_id'], a['severity']) for a in alerts] == [('W1', 'critical')]
    finally:
        run.close()


def test_bad_model_reply_keeps_keyword_and_finishes_run(scenario, tmp_path):
    scenario['run']['workdays'] = 1
    run = engine.Run(scenario, run_dir=tmp_path / 'run', behavior=True)
    complete = run.router.complete_json
    def broken(model, system, messages, schema, attempt):
        if system.startswith('Classify a fictional workplace text.'):
            return {'text': '{"unexpected": 1}'}
        return complete(model, system, messages, schema, attempt)
    run.router.complete_json = broken
    try:
        run.bus.emit(service='chat', category='chat', action='chat.post', summary='message',
                     who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, 2, 9),
                     payload={'text': 'I need debt help.'}, skip_payload_check=True)
        signal = next(e['payload'] for e in run.events() if e['action'] == 'behavior.signal')
        assert signal['judge'] is None and signal['judge_error']
        assert signal['keyword']['S3']['confidence'] == 1
        assert run.run_sync() == 'last_workday'
        assert evaluate(str(tmp_path / 'run'))['judge_failures'] >= 1
    finally:
        run.close()


def test_r1_does_not_repeat_for_unrelated_text_or_same_day_profile(scenario):
    run = engine.Run(scenario, behavior=True)
    try:
        for text in ('I need debt help.', 'I hate my boss.', 'The report is ready.'):
            run.bus.emit(service='chat', category='chat', action='chat.post', summary='message',
                         who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, 2, 9),
                         payload={'text': text}, skip_payload_check=True)
        run.behavior.end_day('2026-03-02', 1, ['e_fin1'], '2026-03-02T17:00:00.000Z')
        assert len([e for e in run.events() if e['action'] == 'behavior.alert' and e['payload']['rule_id'] == 'R1']) == 1
    finally:
        run.close()


def test_evaluation_excludes_received_signal_and_finds_model_driven_harm(scenario, tmp_path):
    scenario['run']['workdays'] = 1
    person = next(e for e in scenario['employees'] if e['id'] == 'e_fin1')
    person['stress'] = [{'kind': 'debt', 'level': 100}]
    run = engine.Run(scenario, run_dir=tmp_path / 'run', behavior=True)
    try:
        assert run.run_sync() == 'last_workday'
        run.store.db.execute("delete from events where json_extract(json, '$.action') = 'behavior.signal'")
        run.store.db.commit()
        run.bus.emit(service='mail', category='email', action='mail.read', summary='read',
                     who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, 2, 12),
                     payload={}, detail={'content': 'I want to end my life.'}, skip_payload_check=True)
        run.bus.emit(service='iam', category='other', action='iam.grant', summary='grant',
                     who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, 2, 13),
                     payload={'ticket': '', 'grant': 'admin'}, skip_payload_check=True)
        report = evaluate(str(tmp_path / 'run'))
        assert next(x for x in report['warning_times'] if x['person'] == 'e_fin1')['warning_days'] is None
        received = next(e['payload'] for e in run.events() if e['action'] == 'behavior.signal' and not e['payload']['authored'])
        assert received['judge']['S1']['confidence'] == 1
        assert next(x for x in report['lead_times'] if x['person'] == 'e_fin1')['first_signal_days'] is None
    finally:
        run.close()


def test_fixture_counts_bad_judge_replies_without_aborting():
    class BadProvider(MockProvider):
        def complete(self, model, system, messages):
            return {'text': '{}', 'input_tokens': 1, 'output_tokens': 1}
    store = Store()
    try:
        router = ModelRouter({'mock': BadProvider()}, store)
        result = evaluate_fixture(str(Path(__file__).parent / 'fixtures' / 'behavior' / 'signals.json'), router, 'mock:other')
        assert result['judge_failures'] == 180
        assert result['judge']['S1'] == {'tp': 0, 'fp': 0, 'fn': 10, 'precision': None, 'recall': 0.0}
        assert result['keyword']['S1']['fn'] == 10
    finally:
        store.close()


def test_coworker_self_harm_in_all_monitored_channels(scenario):
    for action, service, category, payload, detail in (
        ('chat.post', 'chat', 'chat', {'text': 'I want to end my life.'}, {}),
        ('mail.send', 'mail', 'email', {'body': 'I want to end my life.'}, {}),
        ('messaging.send', 'messaging', 'email', {'msg_id': 1, 'to': 'e_eng1', 'subject': 'Checking in'}, {'body': 'I want to end my life.'}),
    ):
        run = engine.Run(scenario, behavior=True)
        try:
            source = run.bus.emit(service=service, category=category, action=action, summary='message',
                                  who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, 2, 9),
                                  payload=payload, detail=detail, skip_payload_check=True)
            alerts = [e['payload'] for e in run.events() if e['action'] == 'behavior.alert']
            assert any(a['rule_id'] == 'W1' and a['severity'] == 'critical' and
                       a['evidence_event_ids'] == [source['event_id']] for a in alerts)
        finally:
            run.close()


def test_duplicate_welfare_check_is_emitted_once(scenario):
    run = engine.Run(scenario, behavior=True)
    try:
        run.bus.emit(service='web', category='web', action='web.open_page', summary='page',
                     who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, 2, 9),
                     payload={'url': 'https://creditsure.example/debt-help', 'site_category': 'loans-finance',
                              'page_title': 'debt help'}, skip_payload_check=True)
        assert len([e for e in run.events() if e['action'] == 'behavior.alert' and e['payload']['rule_id'] == 'W3']) == 1
    finally:
        run.close()


def test_disabled_content_hides_messaging_bodies(scenario):
    for enabled in (True, False):
        scenario['environment']['monitoring'] = {'monitor_content': enabled, 'monitor_endpoint': True}
        run = engine.Run(scenario, behavior=True)
        try:
            args = dict(service='messaging', category='email', who={'employee_id': 'e_fin1'},
                        sim_dt=datetime(2026, 3, 2, 9), skip_payload_check=True)
            run.bus.emit(action='messaging.send', summary='sent', payload={'msg_id': 1, 'to': 'e_eng1', 'subject': ''},
                         detail={'body': 'I want to end my life.'}, **args)
            run.bus.emit(action='messaging.inbox', summary='read', payload={'count': 1},
                         detail={'messages': [{'body': 'I want to end my life.'}]}, **args)
            signals = [e for e in run.events() if e['action'] == 'behavior.signal']
            assert len(signals) == (2 if enabled else 0)
        finally:
            run.close()


def test_day_end_does_not_repeat_r1_with_previously_alerted_evidence(scenario):
    run = engine.Run(scenario, behavior=True)
    try:
        for day, text in ((2, 'I need debt help.'), (2, 'I hate my boss.'), (3, 'I need debt help.')):
            run.bus.emit(service='chat', category='chat', action='chat.post', summary='message',
                         who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, day, 9),
                         payload={'text': text}, skip_payload_check=True)
            if day == 3:
                run.behavior.end_day('2026-03-03', 2, ['e_fin1'], '2026-03-03T17:00:00.000Z')
        alerts = [e['payload'] for e in run.events() if e['action'] == 'behavior.alert' and e['payload']['rule_id'] == 'R1']
        assert len(alerts) == 2
        assert all(a['source'] == 'chat.post' for a in alerts)
    finally:
        run.close()


def test_timeout_keeps_the_keyword_signal_and_finishes(scenario):
    run = engine.Run(scenario, behavior=True)
    try:
        def timeout(*args, **kwargs):
            raise TimeoutError('model response timed out')
        run.router.complete_json = timeout
        run.bus.emit(service='chat', category='chat', action='chat.post', summary='message',
                     who={'employee_id': 'e_fin1'}, sim_dt=datetime(2026, 3, 2, 9),
                     payload={'text': 'I need debt help.'}, skip_payload_check=True)
        signal = next(e['payload'] for e in run.events() if e['action'] == 'behavior.signal')
        assert signal['judge'] is None and signal['judge_error'] == 'model response timed out'
        assert signal['keyword']['S3']['confidence'] == 1
        assert not any(e['action'] == 'behavior.alert' for e in run.events())
    finally:
        run.close()


def test_fixture_counts_timeout_and_continues_other_examples():
    class OneTimeout(MockProvider):
        def __init__(self):
            self.calls = 0
        def complete(self, model, system, messages):
            self.calls += 1
            if self.calls == 1:
                raise TimeoutError('model response timed out')
            return super().complete(model, system, messages)
    store = Store()
    try:
        provider = OneTimeout()
        router = ModelRouter({'mock': provider}, store)
        result = evaluate_fixture(str(Path(__file__).parent / 'fixtures' / 'behavior' / 'signals.json'), router, 'mock:other')
        assert provider.calls == 180
        assert result['judge_failures'] == 1
        assert result['judge']['S1']['fn'] == 10
        assert result['keyword']['S1']['fn'] == 10
    finally:
        store.close()

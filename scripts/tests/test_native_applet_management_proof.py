"""Component-only adversarial proof checks; synthetic objects earn no native credit."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from native_applet_management_proof import check


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def encode(value):
    return base64.urlsafe_b64encode(canonical(value)).decode().rstrip('=')


def decode(value):
    return json.loads(base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fixture():
    realm, governor, station, service, applet = 'realm', 'governor', 'account-station', 'applet-service', 'applet'
    scope = {'kind': 'realm', 'realm_id': realm}
    control = {'kind': 'realm_control', 'realm_id': realm}
    actor = {'kind': 'service', 'service_id': service}
    administrator = {'kind': 'account', 'account_id': {'principal_id': 'principal', 'station_id': station}}
    operations = [
        'ak.self.applet.configuration.command.submit.v1',
        'ak.peer.applet.configuration.command.submit.v1', 'ak.edge.applet.configuration.command.execute.v1',
        'ak.edge.applet.transaction.command.submit.v1',
    ]
    package = {'applet_id': applet, 'service_id': service, 'registration_epoch': 'epoch',
               'package_digest': 'package-digest', 'requested_scopes': ['bot']}
    install = {'applet_id': applet, 'service_id': service, 'registration_epoch': 'epoch',
               'effective_status': 'installed', 'rejections': [], 'registration_event_id': 'registration',
               'capability_grant_ids': ['grant']}
    quota = {'constraint_kind': 'quota', 'max_operation_count': 3, 'constraint_subkind': 'rate', 'effect': 'allow', 'period_ms': 86_400_000, 'constraint_scope': 'per_realm'}
    registration = {'event': {'event_id': 'registration', 'scope_ref': scope}, 'commit': {'commit_id': 'registration-commit'}}
    grant = {'event': {'event_id': 'grant', 'payload': {'grant': {'subject': actor,
             'actions': package['requested_scopes'], 'constraints': [quota]}}}, 'commit': {'commit_id': 'grant-commit'}}

    def original(role):
        event = {'event_id': 'ak:event:' + role, 'kind': 'ak.realm.actor.create', 'scope_ref': control,
                 'realm_id': realm, 'actor_id': actor, 'payload': {'actor_role': role, 'creation_scope': scope,
                 'active_endpoint_keys':[{'device_public_key_did':'did:key:zBot','hpke_key':'zHPKE','possession_signature':'pop'}]}}
        return {'event': event, 'commit': {'event_id': event['event_id'], 'stream_ref': control, 'commit_id': role + '-commit'}}

    bot = original('bot')
    configuration = {'command': 'recover', 'intent': {'request_id': 'configuration', 'service_id': service,
                     'effective_scope': scope, 'selection': {'kind': 'new_bot', 'display_name': 'native'}}, 'approval_signatures': []}
    execution = {'command': 'configure', 'intent': {'request_id': 'configuration', 'service_id': service,
                 'registration_ref': {'event_id': 'registration'}, 'registration_epoch': 'epoch',
                 'originating_actor_id': administrator, 'governance_station_id':governor, 'applet_id':applet,
                 'effective_scope':scope, 'selection':configuration['intent']['selection']}}
    source = {'service_id': service, 'intent_digest': 'sha256:' + digest(execution['intent']),
              'create_event': bot['event'], 'proof': {'signature': 'component-source-proof','verification_method':'service#key'}}
    configured = {'request_id': 'configuration', 'admission_status': 'accepted', 'source_response_body': source}
    origin = 'https://127.0.0.1:19091/'
    worker = {'pid': 12, 'origin': origin, 'executable': 'worker.exe', 'sha256': 'sha256:' + '0' * 64,
              'role': 'cotest_managed_applet_host_worker'}
    cold = {'stopped': {'waited': True, 'before': worker | {'pid': 11}}, 'restarted': worker,
            'records': {'originals': [], 'configurations': [['config-key', '1' * 64]]}}
    exchanges = []
    def exchange(operation, request, response, source_id=governor, destination=service):
        exchanges.append({'operation_id': operation, 'request_body': copy.deepcopy(request),
                          'response_body': copy.deepcopy(response), 'response_status': 200,
                          'request_json_base64url': encode(request), 'decoded_response_bytes_base64url': encode(response),
                          'url': origin + operation, 'explicit_request_headers': {
                          'source-service-id': source_id, 'destination-service-id': destination}})
    e = {'scope': operations, 'realm_id': realm, 'governor': governor, 'account_station': station,
         'installed': install, 'package': package, 'administrator': administrator,
         'service_resolution': {'service_id': service, 'service_kind': 'applet_service'},
         'governor_resolution': {'service_id': governor, 'service_kind': 'station'},
         'registration': registration, 'grant': grant, 'originals':[registration,grant,bot],
         'configuration_request': configuration, 'configured': configured, 'source_execution': execution,
         'cold_source_request': execution, 'cold_source_response': source, 'not_started': {'admission_status': 'not_started'},
         'replay': configured, 'recover': configured, 'cold_recover': configured, 'conflict': {'status': 409},
         'bot_committed': bot, 'cold': cold,
         'processes': [{'origin': 'issuer-g'}, {'origin': 'station-g'}, {'origin': 'issuer-a'}, {'origin': 'station-a'}, worker],
         'observations': {'exchanges': exchanges}}
    configure = configuration | {'command': 'configure'}
    exchange(operations[0], configure, configured)
    exchange(operations[1], {'requester_account_id': administrator['account_id'], 'request': configure}, configured, station, governor)
    for _ in range(2):
        exchange(operations[2], execution, source)
    for item in (bot,):
        body = {'applet_id': applet, 'source_id': governor, 'authoring_context': {'material': {'material': item}}}
        exchange(operations[3], body, {'committed_event_refs': []})
        cold['records']['originals'].append([item['event']['event_id'], json.dumps(body)])
    common = {'events': ['registration', 'grant', 'policy'], 'committed': [registration, grant],
              'actors': [], 'actor_current': [], 'installations': ['installation'], 'registration_instances': ['I'],
              'registration_current': ['I'], 'sources': ['source'], 'grants': ['grant'],
              'quota_counters': [], 'quota_buckets': [], 'quota_consumptions': [], 'completions': []}
    final = copy.deepcopy(common)
    final['events'].extend(['bot'])
    final['committed'].extend([bot])
    final['actors'] = [{'actor_id':{'kind':'realm','realm_actor_id':{'realm_id':realm,'bot_id':'ak:bot:bot'}},'event_id': x['event']['event_id'], 'commit_id': x['commit']['commit_id']} for x in (bot,)]
    final['completions'] = [{'creation_ref': {'event_id': x['event']['event_id']}, 'delivered_at': 'actual-time'} for x in (bot,)]
    final['quota_consumptions'] = [{'grant_id': 'grant', 'operation_identity': x} for x in ('bot',)]
    final['quota_counters'] = [{'grant_id': 'grant', 'consumed': 1}]
    e['snapshots'] = {key: copy.deepcopy(common) for key in ('before_previews', 'after_previews')}
    e['snapshots'].update({key: copy.deepcopy(final) for key in ('completed', 'before_conflict', 'after_conflict', 'after_cold_recover')})
    return json.loads(json.dumps(e))


class NativeAppletManagementProofTests(unittest.TestCase):
    def check(self, value):
        check(value, require=require, digest=digest, decode=decode)

    def test_complete_structural_probe_is_not_native_execution(self):
        self.check(fixture())

    def test_orthogonal_link_and_effect_corruptions_are_rejected(self):
        changes = [
            lambda e: e['scope'].pop(),
            lambda e: e['grant']['event']['payload']['grant']['constraints'][0].update(period_ms=86_400),
            lambda e: e['grant']['event']['payload']['grant']['constraints'][0].update(effect='deny'),
            lambda e: e['bot_committed']['event']['payload']['active_endpoint_keys'][0].update(possession_signature=''),
            lambda e: e['snapshots']['after_conflict']['actors'][0]['actor_id']['realm_actor_id'].update(bot_id='ak:bot:forged'),
            lambda e: e.update(governor=e['account_station']),
            lambda e: e['installed'].update(registration_epoch='different-epoch'),
            lambda e: e['originals'][2]['event'].update(event_id='changed-original'),
            lambda e: e['source_execution']['intent'].update(originating_actor_id={}),
            lambda e: e['configured']['source_response_body']['proof'].update(signature=''),
            lambda e: e['bot_committed']['commit'].update(commit_id='different-commit'),
            lambda e: e['registration']['event'].update(scope_ref={'kind': 'realm', 'realm_id': 'elsewhere'}),
            lambda e: e['snapshots']['after_cold_recover']['quota_consumptions'].clear(),
            lambda e: e['snapshots']['after_previews']['events'].append('unaccepted-event'),
            lambda e: e['snapshots']['after_conflict']['quota_counters'].append({'consumed': 1}),
            lambda e: e['observations']['exchanges'].__setitem__(slice(None), [x for x in e['observations']['exchanges'] if x['operation_id'] != 'ak.peer.applet.configuration.command.submit.v1']),
            lambda e: e['cold']['stopped'].update(waited=False),
            lambda e: e['cold']['records']['originals'].pop(),
            lambda e: e['cold_source_request'].update(command='recover'),
            lambda e: e['conflict'].update(status=200),
        ]
        for index, change in enumerate(changes):
            evidence = copy.deepcopy(fixture())
            change(evidence)
            with self.subTest(mutation=index), self.assertRaises((ValueError, KeyError)):
                self.check(evidence)


if __name__ == '__main__':
    unittest.main()

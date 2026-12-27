"""Read the two live test DBs and save only positions, registered kinds and matches."""
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import unquote, urlsplit


QUERY = """
WITH stream AS (SELECT jsonb_build_object('kind','realm','realm_id', :'realm'::text) AS ref),
nodes AS (
    SELECT c.stream_position AS pos, c.commit_id AS id, c.previous_commit_ref AS prev,
           c.governance_generation AS generation, e.kind AS kind,
           COALESCE(e.state='committed' AND e.realm_id=c.realm_id
               AND e.kind=e.envelope->>'kind'
               AND e.envelope->>'event_id'=c.commit_json->>'event_id'
               AND c.commit_json->>'commit_id'=c.commit_id
               AND c.commit_json->'stream_ref'=c.stream_ref
               AND (c.commit_json->>'stream_position')::bigint=c.stream_position
               AND c.commit_json#>>'{stream_ref,realm_id}'=c.realm_id, false) AS full
    FROM stream_commits c CROSS JOIN stream
    LEFT JOIN canonical_events e ON e.pk=c.event_pk
    WHERE c.realm_id=:'realm' AND c.stream_ref=stream.ref
), snapshots AS (
    SELECT DISTINCT s.snapshot_id AS id, s.governance_generation AS generation,
        CASE WHEN i.account_id::jsonb=:'controller'::jsonb THEN 'controller' ELSE 'agent' END AS owner,
        s.snapshot_json AS doc, head
    FROM realm_state_snapshots s JOIN realm_state_snapshot_issuances i USING (snapshot_id)
    CROSS JOIN stream CROSS JOIN LATERAL jsonb_array_elements(s.snapshot_json->'visible_stream_heads') head
    WHERE s.realm_id=:'realm' AND head->'stream_ref'=stream.ref
        AND i.account_id::jsonb IN (:'controller'::jsonb, :'agent'::jsonb)
), signed AS (
    SELECT id, generation, owner, head->>'commit_id' AS head_id,
        (head->>'stream_position')::bigint AS head_pos,
        doc AS manifest,
        COALESCE(doc#>>'{signature,signature}' <> ''
          AND doc#>>'{signature,verification_method}' <> ''
          AND doc#>>'{signature,created_at}' <> '', false) AS signature_present,
        (doc->>'realm_id'=:'realm' AND doc->>'snapshot_id'=id
          AND (doc->>'governance_generation')::bigint=generation) AS bound,
        (SELECT jsonb_agg(jsonb_build_object('kind',entry#>>'{selector,kind}',
            'id',entry#>>'{revision,commit_id}','pos',(entry#>>'{revision,stream_position}')::bigint))
         FROM realm_state_snapshot_pages pages
         CROSS JOIN LATERAL jsonb_array_elements(pages.entries) entry
         WHERE pages.snapshot_id=snapshots.id) AS entries
    FROM snapshots
), cut AS (
    SELECT head_commit_id AS id, head_stream_position AS pos, snapshot_stream_position AS snap_pos
    FROM replica_authorization_cuts CROSS JOIN stream
    WHERE realm_id=:'realm' AND source_stream_ref=stream.ref
)
SELECT jsonb_build_object('nodes',COALESCE((SELECT jsonb_agg(to_jsonb(nodes) ORDER BY pos) FROM nodes),'[]'),
    'snapshots',COALESCE((SELECT jsonb_agg(to_jsonb(signed)) FROM signed),'[]'),
    'cut',(SELECT to_jsonb(cut) FROM cut),
    'generation',(SELECT generation FROM realm_authorities WHERE realm_id=:'realm'))
"""


def read(role):
    args = ['psql', '-XqAt', '-v', 'ON_ERROR_STOP=1']
    for name in ('realm', 'controller', 'agent'):
        args.extend(['-v', name + '=' + os.environ['ROSTER_' + name.upper()]])
    database = urlsplit(os.environ['ROSTER_' + role + '_DB'])
    if database.scheme not in ('postgres', 'postgresql') or not database.hostname:
        raise RuntimeError(role + ' inventory: database URI unavailable')
    env = dict(os.environ, PGHOST=database.hostname, PGPORT=str(database.port or 5432),
               PGUSER=unquote(database.username or ''), PGPASSWORD=unquote(database.password or ''),
               PGDATABASE=unquote(database.path.lstrip('/')), PGCONNECT_TIMEOUT='5',
               PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=10000')
    proc = subprocess.run(args, input=QUERY, text=True, capture_output=True, env=env)
    if proc.returncode:
        # PostgreSQL errors may echo SQL literals. Retain only a fixed classification.
        reason = next((s for s in ('does not exist', 'syntax error', 'connection refused',
                      'invalid input syntax', 'could not', 'permission denied') if s in proc.stderr), 'query failed')
        raise RuntimeError(role + ' inventory: ' + reason)
    return json.loads(proc.stdout)


def main():
    home, governor = read('HOME'), read('GOVERNOR')
    local = {n['pos']: n for n in home['nodes']}
    origin = {n['pos']: n for n in governor['nodes']}
    registry = json.loads((Path(os.environ.get('COTEST_SPEC_ARTIFACTS_ROOT') or
                                Path(__file__).resolve().parents[2] / 'arkret/spec/v1/artifacts') /
                           'registry/event-kind-registry.json').read_text())
    writers = {r['event_kind']: {w['state_family'] for w in r.get('state_writes', [])}
               for r in registry['event_kinds']}
    known_families = set().union(*writers.values())
    pair = {(s['id'], s['owner']): s['manifest'] for s in governor['snapshots']}
    cut = home['cut'] or {}
    samples = []
    for s in sorted(home['snapshots'], key=lambda row: (row['head_pos'], row['owner'], row['id'])):
        h = origin.get(s['head_pos'], {})
        entries = {}
        for r in s['entries'] or []:
            # Revisions no longer carry a source stream. Only credit entries
            # whose exact commit belongs to the inspected Realm stream.
            if r['kind'] in known_families and origin.get(r['pos'], {}).get('id') == r['id']:
                entries.setdefault(r['pos'], []).append(r)
        samples.append((s, entries, {'owner': s['owner'], 'head': s['head_pos'],
            'issued_on_both': pair.get((s['id'], s['owner'])) == s['manifest'],
            'signature_present': s['signature_present'], 'bound_header': s['bound'],
            'same_generation': s['generation'] == home['generation'] == governor['generation'],
            'governor_head_matches': h.get('id') == s['head_id'],
            'installed_snapshot_position': s['head_pos'] == cut.get('snap_pos')}))
    positions = []
    for pos, g in sorted(origin.items()):
        n = local.get(pos, {})
        signs = []
        for idx, (s, entries, meta) in enumerate(samples):
            if pos > s['head_pos']:
                continue
            for r in entries.get(pos, []):
                signs.append({'snapshot': idx, 'kind': r['kind'], 'id_matches': r['id'] == g['id'],
                              'registered_writer': r['kind'] in writers.get(g['kind'], set())})
        positions.append({'position': pos, 'governor_kind': g['kind'] if g['kind'] in writers else 'unknown',
             'governor_original': g['full'], 'home_commit': bool(n), 'home_original': n.get('full', False),
             'home_matches_governor': bool(n) and n['id'] == g['id'] and n['prev'] == g['prev']
                 and n['generation'] == g['generation'] and (not n['full'] or n['kind'] == g['kind']),
             'origin_chain': g['prev'] == (origin.get(pos-1, {}).get('id') if pos else None),
             'signed_entries': signs})
    out = {'same_generation': home['generation'] is not None and home['generation'] == governor['generation'],
           'verified_head': cut.get('pos'), 'verified_snapshot_position': cut.get('snap_pos'),
           'verified_head_matches': bool(cut) and cut['id'] == origin.get(cut['pos'], {}).get('id'),
           'snapshots': [meta for _,_,meta in samples], 'positions': positions}
    Path(sys.argv[1]).write_text(json.dumps(out, sort_keys=True, separators=(',', ':')) + '\n')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        classification = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        Path(sys.argv[1]).write_text(json.dumps({'diagnostic_error': classification}) + '\n')
        raise SystemExit(1)

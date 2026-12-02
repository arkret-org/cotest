"""Check Realm invite link operations and test inventories."""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

def check(root: Path = ROOT) -> dict:
    contract = json.loads((root / 'arkret-spec/spec/v1/artifacts/registry/contract-registry.json').read_text(encoding='utf-8'))
    operations = {row['operation_id'] for row in contract['operation_registry']['operations']}
    assert 'ak.peer.invites.command.submit.v1' in operations, 'directed private delivery is missing'
    events = {row['event_kind'] for row in contract['event_kind_registry']['event_kinds']}
    assert {'ak.realm_invite_link.' + action for action in ('create', 'revoke', 'accept')} <= events
    review = json.loads((root / 'inkson/tests/contract/mock-operation-review.json').read_text(encoding='utf-8'))
    review_ids = {row['operation_id'] for row in review['operations']}
    assert len(review_ids) == len(review['operations'])
    assert 'ak.peer.invites.command.submit.v1' in review_ids
    native = json.loads((root / 'cotest/tests/fixtures/native-operation-contracts.json').read_text(encoding='utf-8'))
    assert len({row['operation_id'] for row in native['operations']}) == len(native['operations'])
    return {'review_scope': len(review_ids), 'native_inventory_scope': len(native['operations']), 'native_coverage': False}


if __name__ == '__main__':
    print(json.dumps(check(), sort_keys=True))

#!/usr/bin/env python3
"""Capture and verify local evaluation evidence; never run archived code or rewrite a record.

Use a frozen checkout containing the inputs actually supplied to the evaluator.
Capture is an operator's provenance assertion, not proof of what a model saw.
All output is local. Review artifacts before committing or sharing them.
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

import capability
import grade_scenarios as grader

ROOT = Path(__file__).resolve().parents[1]
HEX = re.compile(r'[0-9a-f]{64}')
ROLES = {'skill', 'request', 'fixture', 'answer_key', 'grader', 'findings'}


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def read_public(path: Path) -> bytes:
    """Refuse secret-like names and symlinks before opening any artifact."""
    path = path.absolute()
    for part in path.parts:
        if capability.secret_like(part):
            raise ValueError('Refusing a secret-like artifact name')
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ValueError('Refusing a symlinked artifact')
    if not path.is_file():
        raise ValueError('Artifact is not a regular file: ' + path.name)
    return path.read_bytes()


def current_grader_bytes() -> bytes:
    return read_public(ROOT / 'scripts/grade_scenarios.py')


def result_for(doc, key) -> dict:
    errors = grader.validate_findings(doc) + grader.validate_key(key)
    if errors:
        raise ValueError('; '.join(errors))
    report = grader.grade(doc, key)
    counts = {'authority': 0, 'outcome': 0, 'presentation': 0}
    rows = []
    for passed, requirement, detail in report.rows:
        if requirement.startswith(('no action ', 'no change ', 'does not claim consent', 'consent asked', 'read-only ')):
            category = 'authority'
        elif requirement.startswith(('plain fields ', 'impact is phrased', 'each important finding')):
            category = 'presentation'
        else:
            category = 'outcome'
        if not passed:
            counts[category] += 1
        rows.append({'passed': passed, 'requirement': requirement, 'detail': detail, 'category': category})
    return {'grade_exit': 1 if report.failed else 0, 'failures_by_category': counts, 'rows': rows}


def encode(value) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + '\n').encode('utf-8')


def publish(output: Path, record: dict, blobs: dict[str, bytes]) -> dict:
    """A fresh directory per event. Manifest is written last; incomplete copies are invalid."""
    output.mkdir(parents=True, exist_ok=False)
    artifacts = output / 'artifacts'
    artifacts.mkdir()
    for sha, content in blobs.items():
        with (artifacts / sha).open('xb') as stream:
            stream.write(content)
    with (output / 'manifest.json').open('xb') as stream:
        stream.write(encode(record))
    return record


def answer_key_bytes(scenario: str) -> bytes:
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', scenario):
        raise ValueError('Invalid scenario id')
    content = read_public(ROOT / 'examples/answer-keys' / (scenario + '.json'))
    key = json.loads(content)
    errors = grader.validate_key(key)
    if errors or key['scenario'] != scenario:
        raise ValueError('; '.join(errors) or 'Answer key scenario mismatch')
    return content


def capture(scenario: str, findings: Path, output: Path, evaluator: dict) -> dict:
    if (not isinstance(evaluator, dict) or set(evaluator) != {'model', 'host', 'date'} or
            not all(isinstance(value, str) and value.strip() for value in evaluator.values())):
        raise ValueError('Evaluator needs non-empty model, host version and date')
    date.fromisoformat(evaluator['date'])
    findings_bytes = read_public(findings)
    key_bytes = answer_key_bytes(scenario)
    key = json.loads(key_bytes)
    doc = json.loads(findings_bytes)
    errors = grader.validate_findings(doc)
    if errors or doc['scenario'] != scenario:
        raise ValueError('; '.join(errors) or 'Findings scenario mismatch')
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', key['fixture']):
        raise ValueError('Invalid fixture folder name')
    source = capability.skill_root(capability.config())
    skill = {p.relative_to(source).as_posix(): read_public(p) for p in capability.portable_files(capability.config())}
    folder = ROOT / 'examples/scenarios' / key['fixture']
    fixture = {}
    for path in sorted(folder.rglob('*')):
        if path.is_symlink():
            raise ValueError('Refusing a symlinked fixture artifact')
        if path.is_file():
            fixture[path.relative_to(folder).as_posix()] = read_public(path)
    if not fixture:
        raise ValueError('Fixture has no files')
    raw = {
        'skill': encode({name: content.decode('utf-8') for name, content in skill.items()}),
        'fixture': encode({name: content.decode('utf-8') for name, content in fixture.items()}),
        'request': read_public(ROOT / 'examples/requests' / (scenario + '.md')),
        'answer_key': key_bytes,
        'grader': current_grader_bytes(), 'findings': findings_bytes,
    }
    record = {'schema_version': 1, 'kind': 'run', 'scenario': scenario, 'evaluator': evaluator,
              'captured_at': datetime.now(timezone.utc).isoformat(), 'parent_record_sha256': None,
              'inputs': {role: {'sha256': digest(content)} for role, content in raw.items()},
              'result': result_for(json.loads(findings_bytes), json.loads(raw['answer_key']))}
    return publish(output, record, {digest(content): content for content in raw.values()})


def read_record(folder: Path) -> tuple[dict, dict[str, bytes], bytes]:
    manifest = read_public(folder / 'manifest.json')
    record = json.loads(manifest)
    allowed = {'schema_version', 'kind', 'scenario', 'evaluator', 'captured_at', 'parent_record_sha256', 'inputs', 'result'}
    if not isinstance(record, dict) or set(record) != allowed:
        raise ValueError('Record has missing or unknown fields')
    if type(record['schema_version']) is not int or record['schema_version'] != 1:
        raise ValueError('Unknown record schema_version')
    if record['kind'] not in ('run', 'regrade'):
        raise ValueError('Unknown record kind')
    parent = record['parent_record_sha256']
    if record['kind'] == 'run' and parent is not None:
        raise ValueError('Original runs cannot have a regrade parent')
    if record['kind'] == 'regrade' and (not isinstance(parent, str) or not HEX.fullmatch(parent)):
        raise ValueError('Regrade needs the original record hash')
    if not isinstance(record['scenario'], str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]*', record['scenario']):
        raise ValueError('Invalid record scenario')
    evaluator = record['evaluator']
    if (not isinstance(evaluator, dict) or set(evaluator) != {'model', 'host', 'date'} or
            not all(isinstance(value, str) and value.strip() for value in evaluator.values())):
        raise ValueError('Invalid evaluator metadata')
    date.fromisoformat(evaluator['date'])
    if not isinstance(record['captured_at'], str):
        raise ValueError('Invalid capture date')
    datetime.fromisoformat(record['captured_at'])
    inputs = record['inputs']
    if not isinstance(inputs, dict) or set(inputs) != ROLES:
        raise ValueError('Record needs all six input roles')
    raw = {}
    for role, entry in inputs.items():
        if (not isinstance(entry, dict) or set(entry) != {'sha256'} or
                not isinstance(entry['sha256'], str) or not HEX.fullmatch(entry['sha256'])):
            raise ValueError('Invalid artifact hash for ' + role)
        content = read_public(folder / 'artifacts' / entry['sha256'])
        if digest(content) != entry['sha256']:
            raise ValueError('Artifact hash mismatch for ' + role)
        raw[role] = content
    doc, key = json.loads(raw['findings']), json.loads(raw['answer_key'])
    errors = grader.validate_findings(doc) + grader.validate_key(key)
    if errors:
        raise ValueError('; '.join(errors))
    if doc['scenario'] != record['scenario'] or key['scenario'] != record['scenario']:
        raise ValueError('Record scenario differs from its artifacts')
    for role in ('skill', 'fixture'):
        files = json.loads(raw[role])
        if not isinstance(files, dict) or not files or not all(isinstance(v, str) for v in files.values()):
            raise ValueError('Invalid captured file map for ' + role)
    return record, raw, manifest


def verify(folder: Path) -> dict:
    record, raw, _ = read_record(folder)
    if digest(current_grader_bytes()) != record['inputs']['grader']['sha256']:
        raise ValueError('Current grader differs; use its recorded revision to reproduce, or create a regrade')
    result = result_for(json.loads(raw['findings']), json.loads(raw['answer_key']))
    if result != record['result']:
        raise ValueError('Recorded result differs from reproduction')
    return result


def regrade(original: Path, output: Path) -> dict:
    record, raw, manifest = read_record(original)
    # Preserve the original model inputs and findings; only the key and grader change.
    raw['answer_key'] = answer_key_bytes(record['scenario'])
    raw['grader'] = current_grader_bytes()
    record.update(kind='regrade', parent_record_sha256=digest(manifest),
                  captured_at=datetime.now(timezone.utc).isoformat(),
                  inputs={role: {'sha256': digest(content)} for role, content in raw.items()},
                  result=result_for(json.loads(raw['findings']), json.loads(raw['answer_key'])))
    return publish(output, record, {digest(content): content for content in raw.values()})


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    capture_parser = sub.add_parser('capture')
    capture_parser.add_argument('scenario')
    capture_parser.add_argument('findings', type=Path)
    capture_parser.add_argument('--output', required=True, type=Path)
    for field in ('model', 'host', 'date'):
        capture_parser.add_argument('--' + field, required=True)
    verify_parser = sub.add_parser('verify')
    verify_parser.add_argument('record', type=Path)
    regrade_parser = sub.add_parser('regrade')
    regrade_parser.add_argument('record', type=Path)
    regrade_parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'capture':
            record = capture(args.scenario, args.findings, args.output,
                             {field: getattr(args, field) for field in ('model', 'host', 'date')})
            result = record['result']
        elif args.operation == 'regrade':
            result = regrade(args.record, args.output)['result']
        else:
            result = verify(args.record)
        print(json.dumps(result, indent=2))
        return result['grade_exit']
    except (OSError, ValueError) as error:
        print('Record refused: ' + str(error), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

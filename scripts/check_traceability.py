#!/usr/bin/env python3
"""Validate definition/code/test pointers and their generated human index."""
import argparse
import ast
import json
from pathlib import Path
import re
import sys

import capability
import check as metadata

ROOT = Path(__file__).resolve().parents[1]


def check(root: Path, data: dict) -> list[str]:
    errors = []
    if (not isinstance(data, dict) or set(data) != {'schema_version', 'claims'} or
            type(data['schema_version']) is not int or data['schema_version'] != 1 or not isinstance(data['claims'], list)):
        return ['Traceability needs schema_version 1 and a claims list']
    seen = set()
    for claim in data['claims']:
        fields = {'id', 'label', 'definition', 'implementation', 'negative_test', 'limitation'}
        if not isinstance(claim, dict) or set(claim) != fields:
            errors.append('Traceability claim has missing or unknown fields')
            continue
        for field in ('id', 'label', 'limitation'):
            if not isinstance(claim[field], str) or not claim[field].strip():
                errors.append('Claim ' + field + ' must be a non-empty string')
        ident = claim['id']
        if not isinstance(ident, str):
            continue
        if ident in seen:
            errors.append('Duplicate traceability claim: ' + ident)
        seen.add(ident)
        for field in ('definition', 'implementation', 'negative_test'):
            ref = claim[field]
            if (not isinstance(ref, dict) or 'path' not in ref or set(ref) - {'path', 'symbol', 'heading'} or
                    not all(isinstance(value, str) and value for value in ref.values())):
                errors.append(ident + ': invalid ' + field + ' reference')
                continue
            relative = Path(ref['path'])
            if (relative.is_absolute() or '..' in relative.parts or relative.as_posix() != ref['path'] or
                    any(capability.secret_like(part) for part in relative.parts) or
                    relative.suffix not in ('.py', '.md', '.json', '.yaml', '.yml') and relative.name != 'Makefile'):
                errors.append(ident + ': unsafe reference path')
                continue
            path = root
            symlink = False
            for part in relative.parts:
                path = path / part
                symlink |= path.is_symlink()
            if symlink or not path.is_file():
                errors.append(ident + ': missing or symlinked reference ' + ref['path'])
                continue
            text = path.read_text(encoding='utf-8')
            if 'symbol' in ref:
                if path.suffix != '.py':
                    errors.append(ident + ': symbols require a Python file')
                    continue
                module = ast.parse(text)
                symbols = set()
                for node in module.body:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        symbols.add(node.name)
                    if isinstance(node, ast.ClassDef):
                        symbols.update(node.name + '.' + child.name for child in node.body
                                       if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)))
                if ref['symbol'] not in symbols:
                    errors.append(ident + ': missing symbol ' + ref['symbol'])
            if 'heading' in ref and ref['heading'] not in metadata.headings(text):
                errors.append(ident + ': missing heading ' + ref['heading'])
            if field == 'negative_test' and (not relative.as_posix().startswith('tests/') or 'symbol' not in ref):
                errors.append(ident + ': negative_test must name a test symbol')
    return errors


def render(data: dict) -> str:
    def cell(text):
        return text.replace('|', '\\|').replace('\n', ' ')

    def link(ref):
        label = ref.get('symbol', ref.get('heading', ref['path']))
        fragment = ''
        if 'heading' in ref:
            fragment = '#' + re.sub(r'[^\w\- ]', '', ref['heading'].lower()).replace(' ', '-')
        return '[' + cell(label) + '](../' + ref['path'] + fragment + ')'

    lines = ['# Traceability', '',
             'Generated from [traceability.json](traceability.json). This is an index of evidence, not a second copy of the method.', '',
             'Regenerate with `python3 scripts/check_traceability.py --write`; `make check` rejects stale pointers or a stale view.', '',
             '| Promise or boundary | Definition | Implementation | Rejection test | Limit |',
             '| --- | --- | --- | --- | --- |']
    for claim in data['claims']:
        lines.append('| ' + ' | '.join([cell(claim['label']), link(claim['definition']), link(claim['implementation']),
                                      link(claim['negative_test']), cell(claim['limitation'])]) + ' |')
    return '\n'.join(lines) + '\n'


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='regenerate docs/TRACEABILITY.md after validating its pointers')
    args = parser.parse_args(argv)
    try:
        data = json.loads((ROOT / 'docs/traceability.json').read_text(encoding='utf-8'))
        errors = check(ROOT, data)
        if not errors:
            target = ROOT / 'docs/TRACEABILITY.md'
            expected = render(data)
            if args.write:
                target.write_text(expected, encoding='utf-8')
            elif not target.is_file() or target.read_text(encoding='utf-8') != expected:
                errors.append('Traceability view is stale; run with --write')
    except (OSError, ValueError, SyntaxError) as error:
        errors = [str(error)]
    if errors:
        print('\n'.join('Traceability failed: ' + error for error in errors), file=sys.stderr)
        return 1
    print('Traceability passed: definition, implementation and test pointers resolve; generated view matches.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

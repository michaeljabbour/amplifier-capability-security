"""Explicit public documentation list; no glob can promote a draft into the site."""
import json
from pathlib import Path

import capability


def documents(root: Path) -> list[Path]:
    manifest = root / 'site/publication.json'
    if manifest.is_symlink():
        raise ValueError('Publication manifest must not be a symlink')
    data = json.loads(manifest.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or set(data) != {'schema_version', 'documents'}:
        raise ValueError('Publication manifest needs schema_version and documents only')
    if type(data['schema_version']) is not int or data['schema_version'] != 1:
        raise ValueError('Publication manifest schema_version must be integer 1')
    names = data['documents']
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise ValueError('Publication documents must be a list of relative Markdown paths')
    if len(set(name.casefold() for name in names)) != len(names):
        raise ValueError('Duplicate publication document')
    result = []
    for name in names:
        path = Path(name)
        if (path.is_absolute() or path.as_posix() != name or '..' in path.parts or
                not path.parts or path.parts[0] not in {'docs', 'examples'} or path.suffix != '.md' or
                any(part.startswith('.') or capability.secret_like(part) for part in path.parts)):
            raise ValueError('Invalid publication document path: ' + name)
        current = root
        for part in path.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError('Publication document must not use symlinks: ' + name)
        if not current.is_file():
            raise ValueError('Missing publication document: ' + name)
        result.append(current)
    return result

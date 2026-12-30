"""Relocate a source-bound private peer-patch plan inside acquired trees only."""
import hashlib
import json
from pathlib import Path
import re
import tomllib


def prepare(roots, urls, state, env, required=False):
    plan = Path(roots['core']) / '.ci-peer-patches.json'
    if not plan.is_file():
        if required:
            raise ValueError('private peer configuration absent')
        return env, {}
    raw = plan.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    for root in roots.values():
        if json.loads((Path(root) / '.ci-areas.json').read_text()) .get('peer_patches_sha256') != digest:
            raise ValueError('peer configuration binding differs')
    data = json.loads(raw)
    if data.get('schema') != 1 or set(data.get('scopes', {})) != {'.', 'ui'}:
        raise ValueError('invalid peer configuration schema')
    configs, receipts = {}, {'portable_sha256': digest, 'scopes': {}}
    for scope, entries in data['scopes'].items():
        lines, groups, seen = [], {}, set()
        for e in entries:
            source, key = e['source'], e['key']
            if source != 'crates-io' and source.removesuffix('.git') not in {u.removesuffix('.git') for u in urls.values()}:
                raise ValueError('unregistered peer source')
            if not re.fullmatch(r'[A-Za-z0-9_-]+', key) or (source, key) in seen:
                raise ValueError('invalid or duplicate peer key')
            seen.add((source, key))
            base = Path(roots[e['alias']]).resolve()
            relative = Path(e['path'])
            target = base / relative
            if relative.is_absolute() or '..' in relative.parts or not target.resolve().is_relative_to(base) or any(p.is_symlink() for p in (target, *target.parents) if p.is_relative_to(base)):
                raise ValueError('peer path escape or symlink')
            manifest = target / 'Cargo.toml'
            if not manifest.is_file() or 'package' not in tomllib.loads(manifest.read_text()):
                raise ValueError('peer package manifest absent')
            options = e.get('options', {})
            if set(options) - {'package', 'version'} or any(not isinstance(v, str) for v in options.values()):
                raise ValueError('invalid peer patch options')
            groups.setdefault(source, []).append((key, dict(options, path=target.as_posix())))
        for source, values in groups.items():
            lines.append('[patch.' + json.dumps(source) + ']')
            for key, values in values:
                lines.append(json.dumps(key) + ' = { ' + ', '.join(json.dumps(k) + ' = ' + json.dumps(v) for k,v in values.items()) + ' }')
        path = Path(state) / ('peer-root.toml' if scope == '.' else 'peer-ui.toml')
        path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
        receipts['scopes'][scope] = dict(entries=len(entries), generated_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        for root in roots.values():
            configs[str((Path(root) / scope).resolve())] = str(path)
    return dict(env, KD_SCOPE_CONFIGS=json.dumps(configs)), receipts


def argv(command, env, cwd):
    cfg = json.loads(env.get('KD_SCOPE_CONFIGS', '{}')).get(str(Path(cwd).resolve()))
    if not cfg:
        return command
    position = 3 if command[1:2] == ['nextest'] else 2
    return command[:position] + ['--config', cfg] + command[position:]

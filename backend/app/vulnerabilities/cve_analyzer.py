"""CPE-first analysis of the extracted CVE JSON. No network or database access.

Splits CVEs by CPE presence and affected records by direct CPE presence.
CPE components are binding-level tokens, not canonical WFN or match results.
Original metadata, affected records and applicability expressions are retained.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any, Mapping

FIELDS = ('part', 'vendor', 'product', 'version', 'update', 'edition', 'language',
          'sw_edition', 'target_sw', 'target_hw', 'other')


def _container_items(data: Mapping[str, Any]):
    containers = data.get('containers') or {}
    if isinstance(containers.get('cna'), dict):
        yield 'cna', containers['cna']
    for i, adp in enumerate(containers.get('adp') or []):
        if isinstance(adp, dict):
            yield f'adp[{i}]', adp


def _split_formatted(value: str) -> list[str]:
    """Split only unescaped colons; keep escape sequences intact."""
    fields, token = [], []
    escaped = False
    for ch in value:
        if escaped:
            token.append(ch)
            escaped = False
        elif ch == '\\':
            token.append(ch)
            escaped = True
        elif ch == ':':
            fields.append(''.join(token))
            token = []
        else:
            token.append(ch)
    if escaped:
        raise ValueError('dangling escape')
    fields.append(''.join(token))
    return fields


def analyze_cpe(criteria: Any) -> dict[str, Any]:
    """Structural token extraction only; preserve URI escapes and FS escapes."""
    out = {'criteria': criteria, 'format': None, 'parse_status': 'unparsed',
           **dict.fromkeys(FIELDS)}
    try:
        if not isinstance(criteria, str):
            raise ValueError('not a string')
        if criteria.startswith('cpe:2.3:'):
            out['format'] = 'formatted_string'
            parts = _split_formatted(criteria[8:])
            if len(parts) != 11 or any(p == '' for p in parts):
                raise ValueError('expected eleven nonempty attributes')
        elif criteria.startswith('cpe:/'):
            out['format'] = 'uri'
            parts = criteria[5:].split(':')
            if not 1 <= len(parts) <= 7:
                raise ValueError('expected at most seven URI attributes')
            parts += [''] * (11-len(parts))
            # URI empty/omitted components denote ANY; retain the bound string too.
            if parts[5].startswith('~'):
                packed = parts[5].split('~')
                if len(packed) != 6:
                    raise ValueError('invalid packed edition')
                parts[5] = packed[1]
                parts[7:11] = packed[2:6]
            parts = [p or '*' for p in parts]
        else:
            raise ValueError('unknown CPE binding')
        if parts[0] not in {'a', 'o', 'h', '*', '-'}:
            raise ValueError('invalid part')
        out.update(zip(FIELDS, parts))
        out['parse_status'] = 'parsed'
    except ValueError as exc:
        out['parse_note'] = str(exc)
    return out


def _cpe_part(criteria: Any) -> str:
    part = analyze_cpe(criteria)['part']
    return part if part in {'a', 'o', 'h'} else 'unknown'


def _walk_cpe(node: Any, path: str):
    if isinstance(node, list):
        for i, item in enumerate(node):
            yield from _walk_cpe(item, f'{path}[{i}]')
    elif isinstance(node, dict):
        for key in ('cpeMatch', 'cpe_match'):
            for i, match in enumerate(node.get(key) or []):
                if isinstance(match, dict):
                    criteria = match.get('criteria') or match.get('cpe23Uri')
                    if criteria is not None:
                        yield f'{path}.{key}[{i}]', criteria, match
        for key in ('nodes', 'children', 'configurations'):
            if key in node:
                yield from _walk_cpe(node[key], f'{path}.{key}')


def analyze_cve_record(data: Mapping[str, Any]) -> dict[str, Any]:
    meta = data.get('cveMetadata') or {}
    cve_id = meta.get('cveId')
    if not isinstance(cve_id, str) or not cve_id.startswith('CVE-'):
        raise ValueError('Missing or invalid cveMetadata.cveId')
    with_cpe, without_cpe, applicability, source_conditions = [], [], [], []
    for source, container in _container_items(data):
        provider = (container.get('providerMetadata') or {}).get('shortName')
        source_conditions.append({'source_container': source, 'provider': provider,
                                  **({'configurations': container['configurations']} if 'configurations' in container else {})})
        for i, item in enumerate(container.get('affected') or []):
            if not isinstance(item, dict):
                raise ValueError(f'{source}.affected[{i}] is not an object')
            record = {'source_container': source, 'provider': provider,
                      'affected_index': i, 'affected': item}
            if item.get('cpes'):
                record['cpe_analysis'] = [analyze_cpe(c) for c in item['cpes']]
                parts = sorted({c['part'] for c in record['cpe_analysis'] if c['part'] in {'a','o','h'}})
                record['cpe_parts'] = parts
                with_cpe.append(record)
            else:
                record['analysis_status'] = 'pending_no_direct_cpe'
                without_cpe.append(record)
        if 'cpeApplicability' in container:
            expr = container['cpeApplicability']
            applicability.append({'source_container': source, 'provider': provider,
                'expression': expr,
                'cpe_matches': [{'location': path, 'match': match, 'cpe_analysis': analyze_cpe(criteria)}
                                for path, criteria, match in _walk_cpe(expr, 'cpeApplicability')]})
    direct = sum(len(p['cpe_analysis']) for p in with_cpe)
    app = sum(len(a['cpe_matches']) for a in applicability)
    return {'cveMetadata': meta, 'source_conditions': source_conditions,
            'products_with_cpe': with_cpe, 'products_without_cpe': without_cpe,
            'cpe_applicability': applicability, 'cpe_count': direct + app}


def analyze_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(records, list):
        raise ValueError('Expected a JSON array from cve_extractor.py')
    output = {'summary': {}, 'with_cpe': [], 'without_cpe': []}
    counts = Counter()
    parts = Counter()
    for data in records:
        if not isinstance(data, dict):
            raise ValueError('Each CVE must be an object')
        result = analyze_cve_record(data)
        output['with_cpe' if result['cpe_count'] else 'without_cpe'].append(result)
        counts['products_with_cpe'] += len(result['products_with_cpe'])
        counts['products_without_cpe'] += len(result['products_without_cpe'])
        direct = [c for p in result['products_with_cpe'] for c in p['cpe_analysis']]
        app = [m['cpe_analysis'] for a in result['cpe_applicability'] for m in a['cpe_matches']]
        counts['direct_cpe'] += len(direct)
        counts['applicability_cpe'] += len(app)
        for c in direct + app:
            counts['parsed_cpe' if c['parse_status']=='parsed' else 'unparsed_cpe'] += 1
            parts[c['part'] if c['part'] in {'a','o','h'} else 'unknown'] += 1
    output['summary'] = {'cves': len(records), 'cves_with_cpe': len(output['with_cpe']),
        'cves_without_cpe': len(output['without_cpe']),
        'products': counts['products_with_cpe']+counts['products_without_cpe'],
        **{k: counts[k] for k in ('products_with_cpe','products_without_cpe','direct_cpe','applicability_cpe','parsed_cpe','unparsed_cpe')},
        'cpe_parts': {k: parts[k] for k in ('a','o','h','unknown')}}
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input_file', type=Path)
    parser.add_argument('--output', type=Path, default=Path('backend/data/cve_analyzed/cve_analyzed.json'))
    args = parser.parse_args()
    if args.input_file.resolve() == args.output.resolve():
        parser.error('Output must not overwrite input')
    with args.input_file.open(encoding='utf-8-sig') as f:
        result = analyze_records(json.load(f))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open('w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
        f.write('\n')
    print(json.dumps(result['summary'], ensure_ascii=False, indent=2))
    print(f'Output: {args.output}')


if __name__ == '__main__':
    main()

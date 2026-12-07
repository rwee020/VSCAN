"""Analyze extracted CVEs and write a CPE evidence report in JSON and CSV."""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from itertools import chain
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import unquote

FIELDS = ('part', 'vendor', 'product', 'version', 'update', 'edition', 'language',
          'sw_edition', 'target_sw', 'target_hw', 'other')
IDENTITY_FIELDS = FIELDS[:3]
CONSTRAINT_FIELDS = FIELDS[3:]
AFFECTED_FIELDS = {
    'packageName': 'package_name', 'collectionURL': 'collection_url',
    'platforms': 'platforms', 'configurations': 'configurations',
}
VERSION_FIELDS = (
    'version_kind', 'version_start', 'start_inclusive', 'version_end', 'end_inclusive',
    'version_status', 'version_type', 'version_source', 'changes',
)
CSV_FIELDS = (
    'cve_id', 'analysis_status', 'cpe_source_type', 'cpe_raw', 'cpe_format',
    'parse_status', 'parse_error', *IDENTITY_FIELDS, 'identity_source', 'cpe_version', 'cpe_update',
    *CONSTRAINT_FIELDS[2:], 'vulnerable', 'condition_index', 'version_index', *VERSION_FIELDS,
    'default_status', 'package_name', 'collection_url', 'platforms', 'configurations',
    'container_configurations', 'applicability_path', 'sources', 'occurrence_count',
    'duplicate_candidate', 'affected_vendor', 'affected_product',
)
FORMATTED_VALUE = re.compile(
    r'\?+|(?:\*|\?+)?(?:[a-zA-Z0-9._-]|\\[!-/:-@\[-`{-~])+(?:\*|\?+)?'
)
URI_VALUE = re.compile(
    r'(?:%01)+|(?:%02|(?:%01)+)?(?:[a-zA-Z0-9._~-]|%(?!0[012])[0-9a-fA-F]{2})+'
    r'(?:%02|(?:%01)+)?'
)
IDENTITY_TOKEN = re.compile(r'\\.|([?*])')
VERSION_URL = re.compile(r'^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?//')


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


def _decode_uri_token(encoded: str) -> str:
    if encoded in {'', '-'}:
        return encoded or '*'
    if not URI_VALUE.fullmatch(encoded):
        raise ValueError(f'invalid URI attribute {encoded!r}')

    # Decode ordinary percent escapes as literal text. %01 and %02 instead
    # represent wildcard characters and retain their unescaped form.
    fragments = re.split(r'(%01|%02)', encoded)
    for i in range(0, len(fragments), 2):
        fragment = unquote(fragments[i], errors='strict')
        if fragment and not fragment.isprintable():
            raise ValueError(f'non-printable URI attribute {encoded!r}')
        fragments[i] = re.sub(r'([^\w.\-])', r'\\\1', fragment)
    for i in range(1, len(fragments), 2):
        fragments[i] = '?' if fragments[i] == '%01' else '*'
    decoded = ''.join(fragments)
    return r'\-' if decoded == '-' else decoded


def analyze_cpe(criteria: Any) -> dict[str, Any]:
    """Extract attributes with escaped punctuation and logical values intact."""
    out = {'criteria': criteria, 'format': None, 'parse_status': 'unparsed',
           **dict.fromkeys(FIELDS)}
    try:
        if not isinstance(criteria, str):
            raise ValueError('not a string')
        if criteria.lower().startswith('cpe:2.3:'):
            out['format'] = 'formatted_string'
            parts = _split_formatted(criteria[8:])
            if len(parts) != 11 or any(p == '' for p in parts):
                raise ValueError('expected eleven nonempty attributes')
            for field, token in zip(FIELDS, parts):
                if token not in {'*', '-'} and not FORMATTED_VALUE.fullmatch(token):
                    raise ValueError(f'invalid formatted {field} attribute {token!r}')
        elif criteria.lower().startswith('cpe:/'):
            out['format'] = 'uri'
            parts = criteria[5:].split(':')
            if not 1 <= len(parts) <= 7:
                raise ValueError('expected at most seven URI attributes')
            parts += [''] * (len(FIELDS) - len(parts))
            if parts[0].lower() not in {'a', 'o', 'h', ''}:
                raise ValueError('invalid URI part')
            if parts[5].startswith('~'):
                packed = parts[5].split('~')
                if len(packed) != 6:
                    raise ValueError('invalid packed edition')
                parts[5] = packed[1]
                parts[7:11] = packed[2:6]
            parts = [_decode_uri_token(token) for token in parts]
        else:
            raise ValueError('unknown CPE binding')
        parts[0] = parts[0].lower()
        if parts[0] not in {'a', 'o', 'h', '*', '-'}:
            raise ValueError('invalid part')
        out.update(zip(FIELDS, parts))
        out['parse_status'] = 'parsed'
    except ValueError as exc:
        out['parse_note'] = str(exc)
    return out


def _walk_cpe(node: Any, path: str):
    if isinstance(node, list):
        for i, item in enumerate(node):
            yield from _walk_cpe(item, f'{path}[{i}]')
    elif isinstance(node, dict):
        for key in ('cpeMatch', 'cpe_match'):
            for i, match in enumerate(node.get(key) or []):
                if isinstance(match, dict):
                    for field in ('criteria', 'cpe23Uri'):
                        if field in match:
                            yield f'{path}.{key}[{i}].{field}', match[field], match
        for key in ('nodes', 'children', 'configurations'):
            if key in node:
                yield from _walk_cpe(node[key], f'{path}.{key}')



def _selected_fields(record: Mapping[str, Any], names: Mapping[str, str]) -> dict[str, Any]:
    return {target: record[key] for key, target in names.items() if key in record}


def _explicit_version(value: Any) -> bool:
    return (isinstance(value, str) and bool(value.strip())
            and value.strip().casefold() not in {'all', 'various', '*', '-'}
            and not VERSION_URL.match(value.lstrip()))


def _version_rule(kind: str, start: str | None, start_inclusive: bool | None,
                  end: str | None, end_inclusive: bool | None, status: Any,
                  source: str, record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        'version_kind': kind,
        'version_start': start,
        'start_inclusive': start_inclusive if start is not None else None,
        'version_end': end,
        'end_inclusive': end_inclusive if end is not None else None,
        'version_status': status,
        'version_type': record.get('versionType'),
        'version_source': source,
        'changes': record.get('changes', []),
    }


def _version_bound(record: Mapping[str, Any], including: str,
                   excluding: str) -> tuple[str | None, bool | None, bool]:
    if including in record and excluding in record:
        # The original match or affected object retains both candidate bounds.
        return None, None, True
    for key, inclusive in ((including, True), (excluding, False)):
        if key in record:
            value = record[key]
            return (value, inclusive, False) if isinstance(value, str) else (None, None, True)
    return None, None, False


def _affected_versions(versions: Any) -> list[dict[str, Any]]:
    if versions is None:
        return []
    if not isinstance(versions, list):
        return [_version_rule('unresolved', None, None, None, None, None, 'affected', {})]

    rules = []
    for value in versions:
        record = value if isinstance(value, dict) else {}
        start = record.get('version')
        end, inclusive, invalid_end = _version_bound(record, 'lessThanOrEqual', 'lessThan')
        has_no_end = end is None and not invalid_end
        kind = 'unresolved'
        if has_no_end and isinstance(start, str) and start.casefold() == 'all':
            kind, start = 'all', None
        elif _explicit_version(start) and not invalid_end:
            if has_no_end or (start == end and inclusive):
                kind, end, inclusive = 'exact', start, True
            elif end == '*' or (_explicit_version(end) and start != end):
                kind = 'range'
        if end == '*':
            end = None
        rules.append(_version_rule(
            kind, start if isinstance(start, str) else None, True, end, inclusive,
            record.get('status'), 'affected', record,
        ))
    return rules


def _applicability_version(match: Mapping[str, Any], cpe_version: str | None) -> dict[str, Any]:
    start, start_inclusive, invalid_start = _version_bound(
        match, 'versionStartIncluding', 'versionStartExcluding',
    )
    end, end_inclusive, invalid_end = _version_bound(
        match, 'versionEndIncluding', 'versionEndExcluding',
    )
    if end == '*':
        end = None
    cpe_has_wildcard = cpe_version is not None and any(
        m[1] for m in IDENTITY_TOKEN.finditer(cpe_version)
    )
    cpe_is_explicit = _explicit_version(cpe_version) and not cpe_has_wildcard
    cpe_is_url = bool(cpe_version and VERSION_URL.match(re.sub(r'\\(.)', r'\1', cpe_version)))
    kind = 'unresolved'
    if start is not None or end is not None or invalid_start or invalid_end:
        excludes_cpe_version = cpe_is_explicit and (
            (cpe_version == start and start_inclusive is False)
            or (cpe_version == end and end_inclusive is False)
        )
        if ((cpe_is_explicit or cpe_has_wildcard) and not cpe_is_url
                and not invalid_start and not invalid_end and not excludes_cpe_version
                and (start is None or _explicit_version(start))
                and (end is None or _explicit_version(end))
                and (start != end or (start_inclusive and end_inclusive))):
            kind = 'range'
    elif cpe_version == '*':
        kind = 'all'
    elif cpe_is_explicit and not cpe_is_url:
        kind, start, end = 'exact', cpe_version, cpe_version
        start_inclusive = end_inclusive = True
    else:
        start = cpe_version
    status = 'affected' if match.get('vulnerable') is True else None
    return _version_rule(kind, start, start_inclusive, end, end_inclusive,
                         status, 'cpeApplicability', match)


def _affected_identity(affected: Mapping[str, Any]) -> dict[str, Any]:
    return {'part': None, 'vendor': affected.get('vendor'), 'product': affected.get('product')}


def _condition(raw: Any, source: dict, vulnerability: dict, **original: Any) -> dict:
    cpe = analyze_cpe(raw)
    if 'match' in original:
        match = original['match']
        vulnerability = {
            **vulnerability,
            **_selected_fields(match, {'vulnerable': 'vulnerable'}),
            'versions': [_applicability_version(match, cpe['version'])],
        }
    return {
        'analysis_status': 'analyzed' if cpe['parse_status'] == 'parsed' else 'pending_invalid_cpe',
        'cpe_raw': raw,
        'cpe_format': cpe['format'],
        'parse_status': cpe['parse_status'],
        'parse_error': cpe.get('parse_note'),
        'product_identity': {key: cpe[key] for key in IDENTITY_FIELDS},
        'product_constraints': {key: cpe[key] for key in CONSTRAINT_FIELDS},
        'vulnerability_conditions': vulnerability,
        **original,
        'sources': [source],
        'occurrence_count': 1,
        'duplicate_candidate': False,
    }


def _family_key(identity: Mapping[str, Any]) -> tuple[str, str, str] | None:
    part, vendor, product = (identity[field] for field in IDENTITY_FIELDS)
    if part not in {'a', 'o', 'h'}:
        return None
    for token in (vendor, product):
        if token in {None, '-'} or any(match[1] for match in IDENTITY_TOKEN.finditer(token)):
            return None
    return part, vendor.lower(), product.lower()


def _json_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def _group_conditions(evidence: list[dict]) -> tuple[list[dict], list[dict]]:
    families, unassigned, seen = {}, [], {}
    for condition in evidence:
        # Only valid direct evidence is eligible for an exact merge. The full
        # affected object and any container context are part of the comparison.
        source = condition['sources'][0]
        identity = condition.pop('product_identity')
        parsed = condition['parse_status'] == 'parsed'
        if parsed and source['cpe_source_type'] == 'affected':
            key = _json_key({k: v for k, v in condition.items() if k != 'sources'})
            if key in seen:
                seen[key]['sources'].append(source)
                seen[key]['occurrence_count'] += 1
                continue
            seen[key] = condition
        family = _family_key(identity)
        if family is None:
            identity_source = 'cpe' if parsed else None
            if not parsed and 'affected' in condition:
                identity = _affected_identity(condition['affected'])
                identity_source = 'affected'
            condition['product_identity'] = identity
            condition['identity_source'] = identity_source
            unassigned.append(condition)
        else:
            if family not in families:
                families[family] = {
                    'product_identity': identity, 'identity_source': 'cpe', 'conditions': [],
                }
            # Grouping ignores case, but each condition can retain its spelling.
            if identity != families[family]['product_identity']:
                condition['product_identity'] = identity
            families[family]['conditions'].append(condition)
    return list(families.values()), unassigned


def analyze_cve_record(data: Mapping[str, Any], record_index: int = 0) -> dict[str, Any]:
    meta = data.get('cveMetadata') or {}
    cve_id = meta.get('cveId')
    if not isinstance(cve_id, str) or not cve_id.startswith('CVE-'):
        raise ValueError('Missing or invalid cveMetadata.cveId')

    evidence, pending, applicability, source_conditions = [], [], [], []
    products_with_cpe = 0
    for source, container in _container_items(data):
        provider = (container.get('providerMetadata') or {}).get('shortName')
        base_path = f'containers.{source}'
        source_info = {'source_container': source, 'provider': provider,
                       'input_record_index': record_index}
        context = {}
        if 'configurations' in container:
            context['container_configurations'] = container['configurations']
        if 'cpeApplicability' in container:
            expression = container['cpeApplicability']
            path = f'{base_path}.cpeApplicability'
            context['applicability_path'] = path
            applicability.append({**source_info, 'json_path': path, 'expression': expression})
            for location, raw, match in _walk_cpe(expression, path):
                evidence.append(_condition(
                    raw, {**source_info, 'affected_index': None, 'json_path': location,
                          'cpe_source_type': 'cpeApplicability'},
                    context, match=match,
                ))
        source_conditions.append({**source_info, **context})

        for index, item in enumerate(container.get('affected') or []):
            if not isinstance(item, dict):
                raise ValueError(f'{base_path}.affected[{index}] is not an object')
            affected_path = f'{base_path}.affected[{index}]'
            affected_source = {**source_info, 'affected_index': index}
            vulnerability = {
                **context, **_selected_fields(item, AFFECTED_FIELDS),
                'versions': _affected_versions(item.get('versions')),
                'default_status': item.get('defaultStatus'),
            }
            cpes = item.get('cpes')
            direct = []
            if cpes is not None and not isinstance(cpes, list):
                # Preserve malformed field values with their exact location.
                direct.append(_condition(
                    cpes, {**affected_source, 'json_path': f'{affected_path}.cpes',
                           'cpe_source_type': 'affected'},
                    vulnerability, affected=item,
                ))
                direct[0].update(
                    analysis_status='pending_invalid_cpe', parse_status='unparsed',
                    parse_error='expected cpes array', product_identity=dict.fromkeys(IDENTITY_FIELDS),
                    product_constraints=dict.fromkeys(CONSTRAINT_FIELDS),
                )
            else:
                for cpe_index, raw in enumerate(cpes or []):
                    direct.append(_condition(
                        raw, {**affected_source, 'json_path': f'{affected_path}.cpes[{cpe_index}]',
                              'cpe_source_type': 'affected'},
                        vulnerability, affected=item,
                    ))
            evidence.extend(direct)
            products_with_cpe += bool(direct)
            if not any(condition['parse_status'] == 'parsed' for condition in direct):
                pending.append({
                    'analysis_status': 'pending_invalid_cpe' if direct else 'pending_no_cpe',
                    'product_identity': _affected_identity(item), 'identity_source': 'affected',
                    'affected': item, 'vulnerability_conditions': vulnerability,
                    'sources': [{**affected_source, 'json_path': affected_path}],
                })

    if evidence:
        for product in pending:
            if product['analysis_status'] == 'pending_no_cpe':
                product['analysis_status'] = 'pending_cpe_association'
    families, unassigned = _group_conditions(evidence)
    return {
        'cve_id': cve_id, 'cveMetadata': meta, 'input_record_index': record_index,
        'source_conditions': source_conditions, 'cpe_applicability': applicability,
        'product_families': families, 'unassigned_conditions': unassigned,
        'products_without_cpe': pending, 'products_with_cpe': products_with_cpe,
        'products_without_direct_cpe': sum(
            product['analysis_status'] != 'pending_invalid_cpe' for product in pending
        ),
        'cpe_count': len(evidence),
    }


def _conditions(entry: Mapping[str, Any]):
    for family in entry['product_families']:
        for condition in family['conditions']:
            identity = condition.get('product_identity', family['product_identity'])
            yield identity, family['identity_source'], condition
    for condition in entry['unassigned_conditions']:
        yield condition['product_identity'], condition['identity_source'], condition


def analyze_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(records, list):
        raise ValueError('Expected a JSON array from cve_extractor.py')

    with_cpe, without_cpe = [], []
    counts = Counter(dict.fromkeys((
        'products_with_cpe', 'products_without_cpe', 'cna_cpe', 'adp_cpe',
        'direct_cpe', 'applicability_cpe', 'parsed_cpe', 'unparsed_cpe',
        'raw_cpe_evidence', 'merged_duplicate_conditions', 'retained_conditions',
    ), 0))
    parts = Counter(dict.fromkeys(('a', 'o', 'h', 'unknown'), 0))
    statuses = Counter(dict.fromkeys((
        'pending_no_cpe', 'pending_cpe_association', 'pending_invalid_cpe',
    ), 0))
    family_keys = set()
    raw_strings = set()
    by_cve_cpe = {}
    cves, cves_with_cpe = set(), set()

    for index, data in enumerate(records):
        if not isinstance(data, dict):
            raise ValueError('Each CVE must be an object')
        result = analyze_cve_record(data, index)
        cve_id = result['cve_id']
        cves.add(cve_id)
        pending = result.pop('products_without_cpe')
        statuses.update(product['analysis_status'] for product in pending)
        counts['products_with_cpe'] += result.pop('products_with_cpe')
        counts['products_without_cpe'] += result.pop('products_without_direct_cpe')

        has_cpe = bool(result.pop('cpe_count'))
        if has_cpe:
            with_cpe.append(result)
            cves_with_cpe.add(cve_id)
        if pending or not has_cpe:
            unresolved = {
                'cve_id': cve_id, 'cveMetadata': result['cveMetadata'],
                'input_record_index': index, 'products': pending,
            }
            if not has_cpe:
                for field in ('source_conditions', 'cpe_applicability'):
                    unresolved[field] = result[field]
            without_cpe.append(unresolved)

        for identity, _, condition in _conditions(result):
            family = _family_key(identity)
            if family is not None:
                family_keys.add(family)
            raw = condition['cpe_raw']
            if isinstance(raw, str):
                raw_strings.add(raw)
                by_cve_cpe.setdefault((cve_id, raw), []).append(condition)

            occurrences = condition['occurrence_count']
            counts['retained_conditions'] += 1
            counts['merged_duplicate_conditions'] += occurrences - 1
            counts['raw_cpe_evidence'] += occurrences
            counts['parsed_cpe' if condition['parse_status'] == 'parsed' else 'unparsed_cpe'] += occurrences
            part = identity['part']
            parts[part if part in {'a', 'o', 'h'} else 'unknown'] += occurrences
            for source in condition['sources']:
                counts['cna_cpe' if source['source_container'] == 'cna' else 'adp_cpe'] += 1
                counts['direct_cpe' if source['cpe_source_type'] == 'affected' else 'applicability_cpe'] += 1

    duplicate_evidence = 0
    for conditions in by_cve_cpe.values():
        duplicate_evidence += sum(condition['occurrence_count'] for condition in conditions) - 1
        for condition in conditions:
            condition['duplicate_candidate'] = len(conditions) > 1

    return {
        'summary': {
            'cves': len(cves), 'cves_with_cpe': len(cves_with_cpe),
            'cves_without_cpe': len(cves - cves_with_cpe),
            'products': counts['products_with_cpe'] + counts['products_without_cpe'],
            'products_without_usable_direct_cpe': sum(statuses.values()),
            **counts, 'cpe_parts': dict(parts), 'product_families': len(family_keys),
            'unique_cve_cpe_pairs': len(by_cve_cpe), 'unique_cpe_strings': len(raw_strings),
            'duplicate_evidence': duplicate_evidence, 'pending_products': dict(statuses),
        },
        'with_cpe': with_cpe,
        'without_cpe': without_cpe,
    }


def _csv_rows(cve_id: str, record: Mapping[str, Any], identity: Mapping[str, Any],
              identity_source: str | None, condition_index: int):
    affected = record.get('affected', {})
    constraints = record.get('product_constraints', {})
    vulnerability = record['vulnerability_conditions']
    row = {
        'cve_id': cve_id, **record, **constraints, **vulnerability, **identity,
        'identity_source': identity_source,
        'cpe_source_type': record['sources'][0].get('cpe_source_type'),
        'cpe_version': constraints.get('version'), 'cpe_update': constraints.get('update'),
        'condition_index': condition_index,
        'affected_vendor': affected.get('vendor'), 'affected_product': affected.get('product'),
    }
    versions = vulnerability.get('versions', [])
    for version_index, version in enumerate(versions or [{}]):
        version_row = {**row, **version, 'version_index': version_index if versions else None}
        yield {
            key: json.dumps(version_row[key], ensure_ascii=False)
            if isinstance(version_row.get(key), (list, dict, bool))
            else version_row.get(key)
            for key in CSV_FIELDS
        }


def write_reports(result: Mapping[str, Any], json_path: Path, csv_path: Path) -> None:
    json_path.parent.mkdir(parents=True, exist_ok=True)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with json_path.open('w', encoding='utf-8') as file:
        json.dump(result, file, ensure_ascii=False, indent=2)
        file.write('\n')
    with csv_path.open('w', encoding='utf-8-sig', newline='') as file:
        writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        conditions = chain(
            ((entry['cve_id'], condition, identity, identity_source)
             for entry in result['with_cpe']
             for identity, identity_source, condition in _conditions(entry)),
            ((entry['cve_id'], product, product['product_identity'], product['identity_source'])
             for entry in result['without_cpe'] for product in entry['products']),
        )
        for index, (cve_id, record, identity, identity_source) in enumerate(conditions):
            writer.writerows(_csv_rows(cve_id, record, identity, identity_source, index))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input_file', type=Path)
    parser.add_argument('--output', type=Path, default=Path('backend/data/cve_analyzed/cve_analyzed.json'))
    parser.add_argument('--csv-output', type=Path, help='CSV path (defaults to the JSON path with .csv)')
    args = parser.parse_args()
    csv_path = args.csv_output or args.output.with_suffix('.csv')
    if len({path.resolve() for path in (args.input_file, args.output, csv_path)}) != 3:
        parser.error('Input, JSON output and CSV output must have distinct paths')
    with args.input_file.open(encoding='utf-8-sig') as file:
        result = analyze_records(json.load(file))
    write_reports(result, args.output, csv_path)
    print(json.dumps(result['summary'], ensure_ascii=False, indent=2))
    print(f'JSON output: {args.output}')
    print(f'CSV output: {csv_path}')


if __name__ == '__main__':
    main()

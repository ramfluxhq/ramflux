#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Sylvode LLC
"""Reject transaction bypasses in the storage crate's live account boundary.

This is a conservative source guard, not a Rust or SQL type checker. Managed
connections are crate-private; scan every production Rust file in that crate.
Exceptions name an exact function, never a whole staging/snapshot source file.
Transaction keywords supplied through format! substitutions and calls through
aliased rusqlite types remain review responsibilities because this lightweight
source scanner cannot resolve Rust values or types.
"""
import argparse
import re
from pathlib import Path

BASE = 'crates/ramflux-storage/src/'
ALLOW = {
    ('database.rs', 'call_immediate_result'): 'managed atomic worker transaction; borrowed transaction cannot escape',
    ('account_db/backup/tail.rs', 'commit_full_ack_tail'): 'single call_generation job owns the live writer generation fence and requires autocommit before the J6 transaction',
    ('account_db/full_transfer/target_observation.rs', 'commit_prepared_generation'): 'single call_generation job owns the old-B generation fence; read transaction is rolled back before retiring that writer',
    ('account_db/full_transfer/receiver_contributions/delta.rs', 'drop'): 'rollback of the private receiver-copy database only',
    ('account_db/full_transfer/receiver_contributions/delta.rs', 'advance'): 'atomic private receiver-copy and separate encrypted contribution-ledger updates',
    ('account_db/full_transfer/receiver_contributions/target.rs', 'rebase_target'): 'separate encrypted contribution ledger; actual B is a read-only input',
    ('account_db/full_transfer/receiver_contributions.rs', 'capture'): 'new encrypted private contribution-ledger capture; no live account connection',
    ('account_db/full_transfer/receiver_contributions.rs', 'finish'): 'private contribution-ledger root commit; no live account connection',
    ('account_db/full_transfer/receiver_copy/generation/incremental.rs', 'rebase_current_target'): 'savepoint on the unselected encrypted private generation; current B is only a pinned snapshot',
    ('account_db/full_transfer/receiver_copy/generation.rs', 'write'): 'writes the private G1 database before account-index selection',
    ('account_db/full_transfer/receiver_copy/incremental.rs', 'rebase_current_target'): 'savepoint on the private receiver-copy database; current B is only a pinned snapshot',
    ('account_db/full_transfer/receiver_materialization.rs', 'run'): 'independent private contribution ledger plus private verifier database; live B is not written',
    ('account_db/full_transfer/receiver_materialization.rs', 'actual'): 'savepoint in the private attached verification database, not a live account',
    ('account_db/full_transfer/receiver_projection.rs', 'drop'): 'rollback on the unselected private receiver-copy database',
    ('account_db/full_transfer/receiver_projection.rs', 'project_fixed'): 'restrictive-first projection into the unselected private receiver-copy database',
    ('account_db/full_transfer/source_wire.rs', 'drop'): 'self-owned encrypted wire spool rollback; no live account connection',
    ('account_db/full_transfer/source_wire.rs', 'wire_spool'): 'begin on the self-owned encrypted wire spool; no live account connection',
    ('account_db/full_transfer/source_wire.rs', 'finish'): 'commit the self-owned encrypted wire spool only after complete byte/root computation',
    ('account_db/pairing/schema.rs', 'install'): 'exclusive account-open schema initialization before the managed connection worker starts',
    ('account_db/pairing/schema.rs', 'install_full_adoption_columns'): 'exclusive account-open schema migration before the managed connection worker starts',
    ('account_db/local_search/compact.rs', 'compact'): 'private unpublished encrypted snapshot compaction; VACUUM is outside transactions, locator remapping commits only in the private candidate',
    ('account_db/mls_kv.rs', 'commit_batch'): 'MLS flush: its own immediate transaction when idle, a savepoint inside the open managed account transaction otherwise',
    ('database.rs', 'deferred_transaction'): 'managed deferred entrypoint',
    ('database.rs', 'immediate_transaction'): 'managed immediate entrypoint',
    ('database.rs', 'transaction'): 'sole managed transaction acquisition boundary',
    ('database.rs', 'commit'): 'managed transaction completion boundary',
    ('database.rs', 'drop'): 'managed transaction rollback boundary',
    ('database/park.rs', 'close_parked'): 'suspend: roll back an abandoned open transaction on the parked managed connection immediately before sqlite3_close; no new work starts on it',
    ('account_db/mac_subkeys.rs', 'initialize_archive'): 'atomic authority provenance for private restore staging; live accounts use initialize_managed',
    ('account_db/mac_subkeys.rs', 'initialize_with_fault'): 'private restore staging migration; live accounts use initialize_managed',
    ('account_db/backup_database.rs', 'enqueue_restore_events'): 'private restore staging database',
    ('account_db/backup_media.rs', 'put_backup_media_state'): 'private backup archive/restore staging database (BackupDatabase), not the live managed account connection',
    ('account_db/backup_merge.rs', 'begin_message_merge'): 'private restore staging database',
    ('account_db/backup_merge.rs', 'merge_backup_pipeline'): 'private restore staging database',
    ('account_db/backup_merge.rs', 'finish_merge'): 'private restore staging database',
    ('account_db/backup_merge.rs', 'archive_outbound'): 'private restore staging database',
    ('account_db/backup_native.rs', 'sanitize_native_backup'): 'private native archive snapshot',
    ('account_db/backup_normalization.rs', 'normalize_backup_candidate'): 'atomic single-input normalization of a private restore generation',
    ('account_db/message_footprint/migration.rs', 'complete'): 'chunked completing footprint migration with a persisted cursor; also runs on private restore generations',
}
METHOD = re.compile(r'\.\s*(?:savepoint(?:_with_name)?|transaction(?:_with_behavior)?|unchecked_transaction)\s*(?:::\s*<[^;{}]*>)?\s*\(')
ASSOCIATED = re.compile(r'\b(?:Transaction|Savepoint)\s*::\s*(?:new(?:_unchecked)?|with_name)\b|(?:\bConnection\s*|<[^;{}>]*\bConnection[^;{}>]*>\s*)::\s*(?:savepoint(?:_with_name)?|transaction(?:_with_behavior)?|unchecked_transaction)\b')
SQL = re.compile(r'(?:^|;)\s*(?:BEGIN|SAVEPOINT|COMMIT|END|ROLLBACK|RELEASE)\b', re.I)
FUNCTION = re.compile(r'\bfn\s+(\w+)\s*(?:<[^{}]*>)?\s*\(')
SQL_METHOD = re.compile(
    r'\.\s*(?:execute|execute_batch|prepare|prepare_cached|query_row(?:_and_then)?)\s*\('
)
SQL_ASSOCIATED_METHOD = re.compile(
    r'\bConnection\s*::\s*(?:execute|execute_batch|prepare|prepare_cached|query_row(?:_and_then)?)\s*\('
)
SQL_BINDING = re.compile(
    r'\b(?:const|static|let(?:\s+mut)?)\s+(\w+)(?:\s*:[^=;]+)?\s*='
)


def lex(source):
    """Mask comments and literals while preserving offsets and line numbers."""
    masked, strings, i = list(source), [], 0
    while i < len(source):
        start, end = i, None
        if source.startswith('//', i):
            end = source.find('\n', i)
            if end < 0:
                end = len(source)
        elif source.startswith('/*', i):
            depth, end = 1, i + 2
            while end < len(source) and depth:
                if source.startswith('/*', end):
                    depth, end = depth + 1, end + 2
                elif source.startswith('*/', end):
                    depth, end = depth - 1, end + 2
                else:
                    end += 1
        else:
            raw = re.match(r'(?:b|c)?r(#{0,255})"', source[i:])
            normal = re.match(r'(?:b|c)?"', source[i:])
            char = re.match(r"(?:b)?'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'", source[i:])
            if raw:
                opening = i + raw.end()
                close = source.find('"' + raw[1], opening)
                end = len(source) if close < 0 else close + 1 + len(raw[1])
                strings.append((start, source[opening:close if close >= 0 else len(source)]))
            elif normal:
                opening, end = i + normal.end(), i + normal.end()
                while end < len(source):
                    if source[end] == '\\':
                        end += 2
                    elif source[end] == '"':
                        break
                    else:
                        end += 1
                value = source[opening:end]
                # Rust continuation escapes and escaped whitespace cannot hide BEGIN.
                value = re.sub(r'\\\n\s*', '', value)
                value = re.sub(r'\\([nrt])', lambda match: {'n': '\n', 'r': '\r', 't': '\t'}[match[1]], value)
                value = re.sub(r'\\x([0-9a-fA-F]{2})|\\u\{([0-9a-fA-F_]+)\}', lambda match: chr(int((match[1] or match[2]).replace('_', ''), 16)), value)
                strings.append((start, value))
                end = min(end + 1, len(source))
            elif char:
                end = i + char.end()
        if end is None:
            i += 1
            continue
        for offset in range(start, end):
            if masked[offset] != '\n':
                masked[offset] = ' '
        i = end
    return ''.join(masked), strings


def closing(masked, opening):
    depth = 1
    for i in range(opening + 1, len(masked)):
        depth += (masked[i] == '{') - (masked[i] == '}')
        if depth == 0:
            return i + 1
    return len(masked)


def closing_pair(masked, opening, left='(', right=')'):
    depth = 1
    for i in range(opening + 1, len(masked)):
        depth += (masked[i] == left) - (masked[i] == right)
        if depth == 0:
            return i + 1
    return len(masked)


def argument_ranges(masked, opening):
    """Return top-level argument ranges for one call."""
    ranges = []
    start = opening + 1
    parens = brackets = braces = 0
    for i in range(start, len(masked)):
        char = masked[i]
        if char == '(':
            parens += 1
        elif char == ')':
            if parens == 0 and brackets == 0 and braces == 0:
                ranges.append((start, i))
                return ranges
            parens -= 1
        elif char == '[':
            brackets += 1
        elif char == ']':
            brackets -= 1
        elif char == '{':
            braces += 1
        elif char == '}':
            braces -= 1
        elif char == ',' and parens == 0 and brackets == 0 and braces == 0:
            ranges.append((start, i))
            start = i + 1
    return ranges


def mask_sql_quotes(value):
    """Mask SQL string literals and quoted identifiers while preserving offsets."""
    masked = list(value)
    i = 0
    while i < len(value):
        if value[i] not in "'\"":
            i += 1
            continue
        quote = value[i]
        start = i
        i += 1
        while i < len(value):
            if value[i] == quote:
                if i + 1 < len(value) and value[i + 1] == quote:
                    i += 2
                    continue
                i += 1
                break
            i += 1
        for offset in range(start, i):
            masked[offset] = ' '
    return ''.join(masked)


def without_trigger_programs(value):
    # Trigger programs use BEGIN/END as grammar, not transaction boundaries.
    trigger = re.compile(r'\bCREATE\s+(?:TEMP(?:ORARY)?\s+)?TRIGGER\b', re.I)
    token = re.compile(r'\b(BEGIN|CASE|END)\b', re.I)
    masked_value = mask_sql_quotes(value)
    result, cursor = [], 0
    while match := trigger.search(masked_value, cursor):
        result.append(value[cursor:match.start()])
        begin = re.search(r'\bBEGIN\b', masked_value[match.end():], re.I)
        if begin is None:
            result.append(value[match.start():])
            return ''.join(result)
        body = match.end() + begin.end()
        depth, end = 1, None
        for marker in token.finditer(masked_value, body):
            word = marker[1].upper()
            if word == 'CASE':
                depth += 1
            elif word == 'END':
                depth -= 1
                if depth == 0:
                    end = marker.end()
                    break
        if end is None:
            result.append(value[match.start():])
            return ''.join(result)
        cursor = end
        if cursor < len(value) and value[cursor] == ';':
            cursor += 1
    result.append(value[cursor:])
    return ''.join(result)


def contains_transaction_sql(value):
    without_triggers = without_trigger_programs(value)
    without_comments = re.sub(r'/\*.*?\*/|--[^\n]*', ' ', without_triggers, flags=re.S)
    return bool(SQL.search(without_comments))


def test_ranges(masked):
    if re.search(r'#!\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]', masked):
        return [(0, len(masked))]
    ranges = []
    for match in re.finditer(r'#\s*\[\s*(?:cfg\s*\(\s*test\s*\)|test)\s*\]', masked):
        opening = masked.find('{', match.end())
        semicolon = masked.find(';', match.end())
        if opening >= 0 and not (0 <= semicolon < opening):
            ranges.append((match.start(), closing(masked, opening)))
    return ranges


def violations(source, path):
    masked, strings = lex(source)
    tests = test_ranges(masked)
    functions = []
    for match in FUNCTION.finditer(masked):
        parameters_end = closing_pair(masked, match.end() - 1)
        opening = masked.find('{', parameters_end)
        brackets = 0
        terminated = False
        for char in masked[parameters_end:opening if opening >= 0 else len(masked)]:
            brackets += (char == '[') - (char == ']')
            if char == ';' and brackets == 0:
                terminated = True
                break
        if opening >= 0 and not terminated:
            functions.append((match.start(), closing(masked, opening), match[1]))
    hits = [(match.start(), 'raw transaction/savepoint API') for match in METHOD.finditer(masked)]
    hits.extend(
        (match.start(), 'raw transaction/savepoint API') for match in ASSOCIATED.finditer(masked)
    )
    sql_calls = []
    for match in SQL_METHOD.finditer(masked):
        opening = masked.find('(', match.start())
        ranges = argument_ranges(masked, opening)
        if ranges:
            sql_calls.append((opening, *ranges[0]))
    for match in SQL_ASSOCIATED_METHOD.finditer(masked):
        opening = masked.find('(', match.start())
        ranges = argument_ranges(masked, opening)
        if len(ranges) > 1:
            sql_calls.append((opening, *ranges[1]))

    bindings = []
    for match in SQL_BINDING.finditer(masked):
        end = masked.find(';', match.end())
        if end < 0:
            continue
        values = [value for offset, value in strings if match.end() < offset < end]
        if any(contains_transaction_sql(value) for value in values):
            bindings.append((match.start(), match[1]))
            continue
        joined = ''.join(values)
        if re.search(r'\bconcat\s*!\s*\(', masked[match.end():end]) and contains_transaction_sql(joined):
            bindings.append((match.start(), match[1]))

    for opening, start, end in sql_calls:
        for offset, value in strings:
            if start <= offset < end and contains_transaction_sql(value):
                hits.append((offset, 'raw SQL transaction/savepoint'))
        for match in re.finditer(r'\bconcat\s*!\s*\(', masked[start:end]):
            concat_opening = masked.find('(', start + match.start())
            concat_end = closing_pair(masked, concat_opening)
            joined = ''.join(
                value for offset, value in strings if concat_opening < offset < concat_end
            )
            if contains_transaction_sql(joined):
                hits.append((start + match.start(), 'raw SQL transaction/savepoint'))
        identifier = masked[start:end].strip()
        if re.fullmatch(r'\w+', identifier):
            binding = next(
                (offset for offset, name in reversed(bindings) if offset < opening and name == identifier),
                None,
            )
            if binding is not None:
                hits.append((binding, 'raw SQL transaction/savepoint'))
    found = []
    for offset, reason in hits:
        if any(start <= offset < end for start, end in tests):
            continue
        owner = next((name for start, end, name in reversed(functions) if start <= offset < end), None)
        if (path, owner) not in ALLOW:
            found.append((source.count('\n', 0, offset) + 1, reason))
    return sorted(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    source_root = args.root / BASE
    paths = sorted(source_root.rglob('*.rs'))
    if not paths:
        parser.error(f'no storage Rust sources under {source_root}')
    errors = 0
    for path in paths:
        relative = path.relative_to(source_root).as_posix()
        for line, reason in violations(path.read_text(), relative):
            print(f'{BASE}{relative}:{line}: {reason}; use the managed writer')
            errors += 1
    print(f'Account transaction guard: {len(paths)} files, {errors} violations')
    return int(errors != 0)


if __name__ == '__main__':
    raise SystemExit(main())

####################
#
# Copyright (c) 2018 Fox-IT
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
#
####################
import datetime
import json
import logging
import os
import time

from bloodhound.ad.utils import ADUtils, CollectionException


def checkpoint_path(prefix):
    """
    Path of the resume file for this output prefix.
    """
    if prefix:
        return prefix + '_resume.json'
    return 'bloodhound_resume.json'


def output_filename(prefix, timestamp, basename):
    """
    BloodHound JSON path. An empty prefix matches the historical naming.
    """
    if prefix:
        return prefix + '_' + timestamp + basename
    return timestamp + basename


def guid_filter(search_filter, guid_prefix):
    """
    AND an objectGUID prefix slice onto a search filter. guid_prefix is two
    hex digits, the first byte of objectGUID. The backslash is an LDAP hex
    escape and must be sent with auto_escape disabled, so ldap3 keeps that
    byte instead of searching for a literal backslash.
    """
    if not guid_prefix:
        return search_filter
    return '(&%s(objectGUID=\\%s*))' % (search_filter, guid_prefix)


GUID_SLICES = ['%02x' % i for i in range(256)]


def slice_output_path(filename, prefix):
    return '%s.%s' % (filename, prefix)


def _output_stem(path):
    name = path
    if name.endswith('.partial'):
        name = name[:-len('.partial')]
    if name.endswith('.json'):
        name = name[:-len('.json')]
    return name


def _incomplete_dest(path):
    """
    Unique backup name for an unfinished or about-to-be-replaced output file.

    corp_ts_groups.json.partial -> corp_ts_groups.incomplete.json
    If that exists, corp_ts_groups.incomplete.1.json, .2.json, ...
    """
    stem = _output_stem(path)
    candidate = stem + '.incomplete.json'
    if not os.path.exists(candidate):
        return candidate
    number = 1
    while True:
        candidate = '%s.incomplete.%d.json' % (stem, number)
        if not os.path.exists(candidate):
            return candidate
        number += 1


def preserve_unfinished_output(path):
    """
    Rename a previous attempt instead of deleting it. No-op if the path is
    missing. Never overwrites an existing .incomplete file.
    """
    if not path or not os.path.isfile(path):
        return None
    dest = _incomplete_dest(path)
    try:
        os.replace(path, dest)
    except OSError as exc:
        logging.warning('Could not keep unfinished output %s (%s)', path, exc)
        return None
    logging.info('Kept unfinished output as %s', dest)
    return dest


def _slice_part_paths(path):
    """
    A slice file plus any rotated _01, _02, ... parts that exist.
    """
    paths = [path]
    number = 1
    while True:
        part = '%s_%02d' % (path, number)
        if not os.path.isfile(part):
            break
        paths.append(part)
        number += 1
    return paths


def remove_output(path):
    for name in _slice_part_paths(path):
        for candidate in (name, name + '.partial'):
            preserve_unfinished_output(candidate)


def _write_phase_part(target, meta_type, rows):
    payload = {
        'data': rows,
        'meta': {
            'methods': 0,
            'type': meta_type,
            'count': len(rows),
            'version': 6,
        },
    }
    partial = target + '.partial'
    with open(partial, 'w', encoding='utf-8') as handle:
        json.dump(payload, handle)
        handle.flush()
        try:
            os.fsync(handle.fileno())
        except OSError:
            pass
    os.replace(partial, target)


def concat_slice_files(filename, meta_type, paths, extra_rows=None, max_entries=40000):
    """
    Join finished slice files and any extra objects into the phase JSON file(s),
    rotating at max_entries so large partitioned outputs match OutputWorker.
    """
    clear_phase_outputs(filename)
    stem = _stem(filename)
    chunk = []
    filenumber = 0

    def flush_chunk():
        nonlocal chunk, filenumber
        target = filename if filenumber == 0 else '%s_%02d.json' % (stem, filenumber)
        _write_phase_part(target, meta_type, chunk)
        filenumber += 1
        chunk = []

    def append_rows(new_rows):
        for row in new_rows:
            chunk.append(row)
            if max_entries and len(chunk) >= max_entries:
                flush_chunk()

    for path in paths:
        for part in _slice_part_paths(path):
            with open(part, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
            append_rows(payload.get('data') or [])
    append_rows(extra_rows or [])
    if chunk or filenumber == 0:
        flush_chunk()


def delete_slice_files(paths):
    """
    Remove finished per-slice JSON files (and any rotated parts) after they
    have been concatenated into the final phase output file(s).
    """
    removed = 0
    for path in paths:
        for part in _slice_part_paths(path):
            for candidate in (part, part + '.partial'):
                if os.path.isfile(candidate):
                    try:
                        os.remove(candidate)
                        removed += 1
                    except OSError as exc:
                        logging.warning('Could not remove slice file %s (%s)', candidate, exc)
    if removed:
        logging.debug('Removed %d intermediate slice file(s)', removed)
    return removed


def _stem(filename):
    if filename.endswith('.json'):
        return filename[:-len('.json')]
    return filename


def phase_part_paths(filename):
    """
    The finished file plus any rotated _01, _02, ... parts that exist.
    """
    paths = [filename]
    stem = _stem(filename)
    number = 1
    while True:
        part = '%s_%02d.json' % (stem, number)
        if not os.path.isfile(part):
            break
        paths.append(part)
        number += 1
    return paths


def _load_output(path, meta_type):
    try:
        with open(path, 'r', encoding='utf-8') as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(payload, dict):
        return None
    rows = payload.get('data')
    meta = payload.get('meta') or {}
    if not isinstance(rows, list):
        return None
    if meta.get('type') != meta_type:
        return None
    if meta.get('count') != len(rows):
        return None
    return len(rows)


def valid_phase_count(filename, meta_type):
    """
    Total objects when every part of this phase is complete JSON, else None.
    """
    if not os.path.isfile(filename):
        return None
    total = 0
    for path in phase_part_paths(filename):
        count = _load_output(path, meta_type)
        if count is None:
            return None
        total += count
    return total


def clear_phase_outputs(filename):
    """
    Move a previous attempt aside so --resume can collect the phase again
    without deleting what was already written. .partial files and any JSON
    that would have been overwritten become *.incomplete.json (then
    *.incomplete.1.json, ...).
    """
    names = [filename, filename + '.partial']
    stem = _stem(filename)
    number = 1
    while True:
        part = '%s_%02d.json' % (stem, number)
        partial = part + '.partial'
        if not os.path.exists(part) and not os.path.exists(partial):
            break
        names.append(part)
        names.append(partial)
        number += 1
    for name in names:
        preserve_unfinished_output(name)


_DN_CACHE_PHASES = (
    ('users', 'users.json', 'User'),
    ('computers', 'computers.json', 'Computer'),
    ('groups', 'groups.json', 'Group'),
    ('ous', 'ous.json', 'OU'),
    ('gpos', 'gpos.json', 'GPO'),
    ('containers', 'containers.json', 'Container'),
)

META_TYPE_TO_OBJECT_TYPE = {
    meta_type: object_type for meta_type, _, object_type in _DN_CACHE_PHASES
}


def hydrate_caches_from_file(addomain, path, object_type):
    """
    Load objects from a single BloodHound JSON file (or slice file plus its
    rotated parts) into addomain's in-memory dncache, computersidcache,
    samobjectcache, and spncache.
    """
    loaded = 0
    for part in _slice_part_paths(path):
        try:
            with open(part, 'r', encoding='utf-8') as handle:
                payload = json.load(handle)
        except (OSError, ValueError):
            continue
        for row in payload.get('data') or []:
            if not isinstance(row, dict):
                continue
            props = row.get('Properties') or {}
            oid = row.get('ObjectIdentifier')
            if not oid:
                continue
            link = {
                'ObjectIdentifier': oid,
                'ObjectType': object_type,
            }
            dn = props.get('distinguishedname') or props.get('distinguishedName')
            if dn:
                key = ADUtils.normalize_dn(dn)
                if key:
                    addomain.dncache[key] = link
                    loaded += 1
                raw = str(dn).upper()
                if raw and raw != key:
                    addomain.dncache[raw] = link
            if object_type == 'Computer':
                cname = props.get('name')
                if cname and str(oid).upper().startswith('S-1-'):
                    addomain.computersidcache.put(str(cname).rstrip('.').lower(), oid)
            if object_type in ('User', 'Computer'):
                sam = props.get('samaccountname')
                if sam:
                    addomain.samobjectcache.put(str(sam).lower(), link)
                spns = props.get('serviceprincipalnames') or []
                if isinstance(spns, str):
                    spns = [spns]
                for spn in spns:
                    if spn:
                        addomain.spncache.put(str(spn).lower(), link)
    return loaded


def hydrate_dn_cache(addomain, prefix, timestamp):
    """
    Fill the in-memory DN, computer SID, SAM, and SPN caches from BloodHound
    JSON already on disk.

    --resume skips completed phases, but caches are not stored in the
    checkpoint. Without this, resumed phases fall back to LDAP lookups.
    """
    loaded = 0
    for meta_type, basename, object_type in _DN_CACHE_PHASES:
        filename = output_filename(prefix, timestamp, basename)
        if valid_phase_count(filename, meta_type) is None:
            continue
        for path in phase_part_paths(filename):
            loaded += hydrate_caches_from_file(addomain, path, object_type)
    if loaded:
        logging.info('Loaded %d objects into the DN cache from previous output', loaded)
    return loaded


def prepare_phase(resume, phase, filename, meta_type):
    """
    False when this phase is already stored and its JSON checks out.
    """
    if resume is not None and resume.phase_done(phase):
        count = valid_phase_count(filename, meta_type)
        if count is None:
            logging.warning('%s was marked done but %s is incomplete. Collecting it again.', phase, filename)
        else:
            logging.info('Skipping %s, %s is complete (%d objects)', phase, filename, count)
            return False
    logging.info('Collecting %s', phase)
    clear_phase_outputs(filename)
    return True


def finish_phase(resume, phase, status):
    if resume is not None and status and status[0]:
        resume.mark(phase)


class CollectionResume(object):
    """
    Remembers which collection phases have been written so a later run can
    continue after the last finished JSON file.
    """

    def __init__(self, path, domain, collection, timestamp, prefix, phases, schema_map, slices=None):
        self.path = path
        self.domain = domain
        self.collection = collection
        self.timestamp = timestamp
        self.prefix = prefix
        self.phases = list(phases)
        self.schema_map = dict(schema_map or {})
        self.slices = dict(slices or {})

    @staticmethod
    def _discover_prefix():
        """
        When --resume is given without --outputprefix, use the only checkpoint
        in the working directory.
        """
        found = []
        try:
            names = os.listdir('.')
        except OSError as exc:
            raise CollectionException('Could not list the working directory for a resume checkpoint (%s)' % exc)
        for name in names:
            if name == 'bloodhound_resume.json':
                found.append('')
            elif name.endswith('_resume.json'):
                found.append(name[:-len('_resume.json')])
        if not found:
            return ''
        if len(found) == 1:
            return found[0]
        labels = [name or 'bloodhound_resume.json' for name in sorted(found)]
        raise CollectionException(
            'More than one resume checkpoint is in this directory (%s). Pass --outputprefix to choose one.' % ', '.join(labels))

    @classmethod
    def open(cls, prefix, domain, collection, resume):
        if resume and not prefix:
            prefix = cls._discover_prefix()
        path = checkpoint_path(prefix)
        domain_name = (domain or '').upper()
        methods = sorted(set(collection))
        stored_prefix = prefix or ''
        if resume:
            if not os.path.isfile(path):
                raise CollectionException('No resume checkpoint at %s' % path)
            try:
                with open(path, 'r', encoding='utf-8') as handle:
                    data = json.load(handle)
            except (OSError, ValueError) as exc:
                raise CollectionException('Could not read resume checkpoint %s (%s)' % (path, exc))
            saved_domain = str(data.get('domain') or '').upper()
            saved_methods = sorted(data.get('collection') or [])
            if saved_domain != domain_name:
                raise CollectionException('Resume checkpoint is for %s, not %s' % (saved_domain or 'an unknown domain', domain_name or 'an unknown domain'))
            migrated_certservices = False
            if saved_methods != methods:
                added = set(methods) - set(saved_methods)
                removed = set(saved_methods) - set(methods)
                if added == {'certservices'} and not removed:
                    logging.info(
                        'Resume checkpoint has no CertServices phase. Finished phases are kept and certificate services will be collected.')
                    saved_methods = methods
                    migrated_certservices = True
                else:
                    raise CollectionException(
                        'Resume checkpoint collection is %s, not %s' % (
                            ', '.join(saved_methods) or 'empty',
                            ', '.join(methods) or 'empty'))
            if (data.get('prefix') or '') != stored_prefix:
                raise CollectionException('Resume checkpoint prefix does not match --outputprefix')
            timestamp = data.get('timestamp')
            if not timestamp:
                raise CollectionException('Resume checkpoint has no output timestamp')
            state = cls(path, saved_domain, saved_methods, timestamp, stored_prefix, data.get('phases') or [], data.get('schema_map') or {}, data.get('slices') or {})
            if stored_prefix:
                logging.info('Resuming collection from %s (output prefix %s)', path, stored_prefix)
            else:
                logging.info('Resuming collection from %s', path)
            if migrated_certservices:
                state.save()
            return state
        timestamp = datetime.datetime.fromtimestamp(time.time()).strftime('%Y%m%d%H%M%S') + '_'
        state = cls(path, domain_name, methods, timestamp, stored_prefix, [], {})
        state.save()
        return state

    def has_schema(self):
        return 'schema' in self.phases and bool(self.schema_map)

    def phase_done(self, phase):
        return phase in self.phases

    def set_schema(self, guid_map):
        self.schema_map = dict(guid_map)

    def mark(self, phase):
        if phase not in self.phases:
            self.phases.append(phase)
        self.save()

    def slice_done(self, phase, prefix):
        return prefix in self.slices.get(phase, [])

    def mark_slice(self, phase, prefix):
        done = self.slices.setdefault(phase, [])
        if prefix not in done:
            done.append(prefix)
        self.save()

    def save(self):
        payload = {
            'domain': self.domain,
            'collection': self.collection,
            'timestamp': self.timestamp,
            'prefix': self.prefix,
            'phases': self.phases,
            'schema_map': self.schema_map,
            'slices': self.slices,
        }
        partial = self.path + '.partial'
        with open(partial, 'w', encoding='utf-8') as handle:
            json.dump(payload, handle)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(partial, self.path)

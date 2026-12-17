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

import logging
import os
import queue
import threading
import calendar
from bloodhound.ad.utils import ADUtils, AceResolver, CollectionException, ldap_search_count
from bloodhound.ad.computer import ADComputer
from bloodhound.ad.structures import LDAP_SID
from bloodhound.enumeration.acls import AclEnumerator, parse_binary_acl, parse_gmsa_acl
from bloodhound.enumeration.outputworker import OutputWorker
from bloodhound.enumeration.resume import (
    GUID_SLICES, META_TYPE_TO_OBJECT_TYPE, concat_slice_files, delete_slice_files,
    finish_phase, hydrate_caches_from_file, hydrate_dn_cache, output_filename,
    prepare_phase, remove_output, slice_output_path,
)

class MembershipEnumerator(object):
    """
    Class to enumerate memberships in the domain.
    Contains the dumping functions which
    methods from the bloodhound.ad module.
    """
    def __init__(self, addomain, addc, collect, disable_pooling):
        """
        Membership enumeration. Enumerates all groups/users/other memberships.
        """
        self.addomain = addomain
        self.addc = addc
        # Store collection methods specified
        self.collect = collect
        self.disable_pooling = disable_pooling
        self.aclenumerator = AclEnumerator(addomain, addc, collect)
        self.aceresolver = AceResolver(addomain, addomain.objectresolver)
        self.result_q = None
        self.resume = None
        self._writer_thread = None
        self._search_mark = None
        self._acl_pool_open = False
        self._pending_acl = []

    def _start_writer(self, worker, args):
        status = []

        def run():
            try:
                status.append(worker(*args))
            except Exception:
                logging.exception('Failed while writing collection output')
                status.append(False)

        self._writer_thread = threading.Thread(target=run)
        self._writer_thread.daemon = True
        self._writer_thread.start()
        return status

    def _finish_writer(self, phase, status):
        self.result_q.join()
        if self._writer_thread is not None:
            self._writer_thread.join()
        finish_phase(self.resume, phase, status)
        if self._search_mark is not None:
            logging.info('%s: %d LDAP searches', phase, ldap_search_count() - self._search_mark)

    def _open_acl_pool(self):
        if not self._acl_pool_open:
            self.aclenumerator.init_pool()
            self._acl_pool_open = True

    def _close_acl_pool(self):
        if self._acl_pool_open:
            self.aclenumerator.pool.close()
            self.aclenumerator.pool.join()
            self._acl_pool_open = False
            self._pending_acl = []

    def _wait_pending_acl(self):
        pending = self._pending_acl
        self._pending_acl = []
        for async_res in pending:
            async_res.wait()

    def _handle_acl_error(self, obj, exc):
        name = (obj.get('Properties') or {}).get('name') or obj.get('ObjectIdentifier') or 'unknown'
        logging.warning('Failed to parse ACL for %s: %s', name, exc)
        self._emit(obj)

    def _submit_acl(self, obj, objtype, raw_sd):
        if self.disable_pooling:
            try:
                self.process_acldata(parse_binary_acl(obj, objtype, raw_sd, self.addc.objecttype_guid_map))
            except Exception as exc:
                self._handle_acl_error(obj, exc)
            return
        async_res = self.aclenumerator.pool.apply_async(
            parse_binary_acl,
            args=(obj, objtype, raw_sd, self.addc.objecttype_guid_map),
            callback=self.process_acldata,
            error_callback=lambda exc, item=obj: self._handle_acl_error(item, exc),
        )
        self._pending_acl.append(async_res)

    def _end_writer(self):
        self._wait_pending_acl()
        self.result_q.put(None)
        self.result_q.join()
        if self._writer_thread is not None:
            self._writer_thread.join()

    def _emit(self, obj):
        if getattr(self, '_capture', False):
            self._captured.append(obj)
        else:
            self.result_q.put(obj)

    def _collect(self, phase, filename, meta_type, fetch, fill, extras=None):
        """
        Run one output phase. With --partition-ldap, each objectGUID slice is
        its own file and a finished slice is skipped on resume.
        """
        if not getattr(self.addc, 'partition_ldap', False):
            self.result_q = queue.Queue()
            status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, meta_type, filename))
            try:
                fill(fetch(None))
                if extras:
                    extras()
            finally:
                self._close_acl_pool()
                self.result_q.put(None)
            self._finish_writer(phase, status)
            return

        acl = 'acl' in self.collect
        if acl and not self.disable_pooling:
            self._open_acl_pool()
        slice_files = []
        slice_obj_type = META_TYPE_TO_OBJECT_TYPE.get(meta_type)
        try:
            for prefix in GUID_SLICES:
                path = slice_output_path(filename, prefix)
                if self.resume is not None and self.resume.slice_done(phase, prefix) and os.path.isfile(path):
                    logging.info('Skipping %s slice %s', phase, prefix)
                    if slice_obj_type:
                        hydrate_caches_from_file(self.addomain, path, slice_obj_type)
                    slice_files.append(path)
                    continue
                remove_output(path)
                logging.info('Collecting %s slice %s', phase, prefix)
                self.result_q = queue.Queue()
                self._pending_acl = []
                status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, meta_type, path))
                fill(fetch(prefix))
                self._end_writer()
                if not status or not status[0]:
                    raise CollectionException('Could not write %s slice %s' % (phase, prefix))
                if self.resume is not None:
                    self.resume.mark_slice(phase, prefix)
                slice_files.append(path)
        finally:
            self._close_acl_pool()
        extra_rows = []
        if extras:
            self._captured = []
            self._capture = True
            extras()
            self._capture = False
            extra_rows = self._captured
        concat_slice_files(filename, meta_type, slice_files, extra_rows)
        if self.resume is not None:
            self.resume.mark(phase)
        delete_slice_files(slice_files)
        if self._search_mark is not None:
            logging.info('%s: %d LDAP searches', phase, ldap_search_count() - self._search_mark)

    def get_membership(self, member):
        """
        Attempt to resolve the membership (DN) of a group to an object
        Moved to addomain logic since we need DN resolving in other files
        """
        return self.addomain.get_dn_from_cache_or_ldap(member)

    @staticmethod
    def get_primary_membership(entry):
        """
        Construct primary membership from RID to SID (BloodHound 3.0 only)
        """
        try:
            primarygroupid = int(entry['attributes']['primaryGroupID'])
        except (TypeError, KeyError):
            # Doesn't have a primarygroupid, means it is probably a Group instead of a user
            return None
        try:
            objectsid = entry['attributes']['objectSid']
        except KeyError:
            return None
        return '%s-%d' % ('-'.join(objectsid.split('-')[:-1]), primarygroupid)

    @staticmethod
    def add_user_properties(user, entry):
        """
        Resolve properties for user objects
        """
        props = user['Properties']
        # print entry
        # Is user enabled? Checked by seeing if the UAC flag 2 (ACCOUNT_DISABLED) is not set
        props['enabled'] = ADUtils.get_entry_property(entry, 'userAccountControl', default=0) & 2 == 0
        props['lastlogon'] = ADUtils.win_timestamp_to_unix(
            ADUtils.get_entry_property(entry, 'lastLogon', default=0, raw=True)
        )
        props['lastlogontimestamp'] = ADUtils.win_timestamp_to_unix(
            ADUtils.get_entry_property(entry, 'lastlogontimestamp', default=0, raw=True)
        )
        if props['lastlogontimestamp'] == 0:
            props['lastlogontimestamp'] = -1
        props['pwdlastset'] = ADUtils.win_timestamp_to_unix(
            ADUtils.get_entry_property(entry, 'pwdLastSet', default=0, raw=True)
        )
        props['dontreqpreauth'] = ADUtils.get_entry_property(entry, 'userAccountControl', default=0) & 0x00400000 == 0x00400000
        props['pwdneverexpires'] = ADUtils.get_entry_property(entry, 'userAccountControl', default=0) & 0x00010000 == 0x00010000
        props['sensitive'] = ADUtils.get_entry_property(entry, 'userAccountControl', default=0) & 0x00100000 == 0x00100000
        props['serviceprincipalnames'] = ADUtils.get_entry_property(entry, 'servicePrincipalName', [])
        props['hasspn'] = len(props['serviceprincipalnames']) > 0
        props['displayname'] = ADUtils.get_entry_property(entry, 'displayName')
        props['email'] = ADUtils.get_entry_property(entry, 'mail')
        props['title'] = ADUtils.get_entry_property(entry, 'title')
        props['homedirectory'] = ADUtils.get_entry_property(entry, 'homeDirectory')
        props['description'] = ADUtils.get_entry_property(entry, 'description')
        props['userpassword'] = ADUtils.ensure_string(ADUtils.get_entry_property(entry, 'userPassword'))
        props['admincount'] = ADUtils.get_entry_property(entry, 'adminCount', 0) == 1
        if len(ADUtils.get_entry_property(entry, 'msDS-AllowedToDelegateTo', [])) > 0:
            props['allowedtodelegate'] = ADUtils.get_entry_property(entry, 'msDS-AllowedToDelegateTo', [])
        props['sidhistory'] = [LDAP_SID(bsid).formatCanonical() for bsid in ADUtils.get_entry_property(entry, 'sIDHistory', [])]
        # v4 props
        whencreated = ADUtils.get_entry_property(entry, 'whencreated', default=0)
        if isinstance(whencreated, int):
            props['whencreated'] = whencreated
        else:
            props['whencreated'] = calendar.timegm(whencreated.timetuple())
        props['unixpassword'] = ADUtils.ensure_string(ADUtils.get_entry_property(entry, 'unixuserpassword'))
        props['unicodepassword'] = ADUtils.ensure_string(ADUtils.get_entry_property(entry, 'unicodepwd'))
        props['logonscript'] = ADUtils.ensure_string(ADUtils.get_entry_property(entry, 'scriptpath'))
        props['samaccountname'] = ADUtils.ensure_string(ADUtils.get_entry_property(entry, 'sAMAccountName'))
        # Non-default schema?
        # props['sfupassword'] = ADUtils.ensure_string(ADUtils.get_entry_property(entry, 'msSFU30Password'))
        props['sfupassword'] = None

    def _fill_users(self, entries, with_properties, acl):
        if acl and not self.disable_pooling:
            self._open_acl_pool()
        for entry in entries:
            self._process_user(entry, with_properties, acl)

    def _process_user(self, entry, with_properties, acl):
        resolved_entry = ADUtils.resolve_ad_entry(entry)
        if resolved_entry['type'] == 'trustaccount':
            return
        user = {
            "AllowedToDelegate": [],
            "ObjectIdentifier": ADUtils.get_entry_property(entry, 'objectSid'),
            "PrimaryGroupSID": MembershipEnumerator.get_primary_membership(entry),
            "ContainedBy": None,
            "Properties": {
                "name": resolved_entry['principal'],
                "domain": self.addomain.domain.upper(),
                "domainsid": self.addomain.domain_object.sid,
                "highvalue": False,
                "distinguishedname": ADUtils.get_entry_property(entry, 'distinguishedName', '').upper(),
                "unconstraineddelegation": ADUtils.get_entry_property(entry, 'userAccountControl', default=0) & 0x00080000 == 0x00080000,
                "trustedtoauth": ADUtils.get_entry_property(entry, 'userAccountControl', default=0) & 0x01000000 == 0x01000000,
                "passwordnotreqd": ADUtils.get_entry_property(entry, 'userAccountControl', default=0) & 0x00000020 == 0x00000020
            },
            "Aces": [],
            "SPNTargets": [],
            "HasSIDHistory": [],
            "IsDeleted": ADUtils.get_entry_property(entry, 'isDeleted', default=False)
        }
        if with_properties:
            MembershipEnumerator.add_user_properties(user, entry)
            if 'allowedtodelegate' in user['Properties']:
                delegatehosts = user['Properties']['allowedtodelegate']
                if isinstance(delegatehosts, str):
                    delegatehosts = [delegatehosts]
                seen_delegates = set()
                for host in delegatehosts:
                    resolved_delegate = ADUtils.resolve_delegation_target(self.addomain, host)
                    if resolved_delegate and resolved_delegate['ObjectIdentifier'] not in seen_delegates:
                        seen_delegates.add(resolved_delegate['ObjectIdentifier'])
                        user['AllowedToDelegate'].append(resolved_delegate)
            if len(user['Properties']['sidhistory']) > 0:
                for historysid in user['Properties']['sidhistory']:
                    user['HasSIDHistory'].append(self.aceresolver.resolve_sid(historysid))
        if ADUtils.get_entry_property(entry, 'msDS-GroupMSAMembership', default=b'', raw=True) != b'':
            self.parse_gmsa(user, entry)
        linkentry = {
            "ObjectIdentifier": resolved_entry['objectid'],
            "ObjectType": ADUtils.normalize_object_type(resolved_entry['type'])
        }
        self.addomain.dncache[ADUtils.normalize_dn(entry['dn'])] = linkentry
        sam = ADUtils.get_entry_property(entry, 'sAMAccountName', '')
        if sam and resolved_entry['objectid']:
            self.addomain.samobjectcache.put(str(sam).lower(), linkentry)
        spns = ADUtils.get_entry_property(entry, 'servicePrincipalName', [])
        if isinstance(spns, str):
            spns = [spns]
        if spns and resolved_entry['objectid']:
            for spn in spns:
                if spn:
                    self.addomain.spncache.put(str(spn).lower(), linkentry)
        if acl:
            self._submit_acl(user, 'user', ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True))
        else:
            self.result_q.put(user)

    def enumerate_users(self, timestamp="", fileNamePrefix=""):
        filename = output_filename(fileNamePrefix, timestamp, 'users.json')
        if not prepare_phase(self.resume, 'users', filename, 'users'):
            return
        self._search_mark = ldap_search_count()

        # Should we include extra properties in the query?
        with_properties = 'objectprops' in self.collect
        acl = 'acl' in self.collect
        if self.addc.partition_ldap:
            self._collect(
                'users', filename, 'users',
                lambda prefix: self.addc.get_users(include_properties=with_properties, acl=acl, guid_prefix=prefix),
                lambda found: self._fill_users(found, with_properties, acl),
                self.write_default_users)
            return

        entries = self.addc.get_users(include_properties=with_properties, acl=acl)
        logging.debug('Writing users to file: %s', filename)

        # Use a separate queue for processing the results
        self.result_q = queue.Queue()
        writer_status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, 'users', filename))

        if acl and not self.disable_pooling:
            self._open_acl_pool()

        # This loops over a generator, results are fetched from LDAP on the go
        try:
            for entry in entries:
                self._process_user(entry, with_properties, acl)
            self.write_default_users()
        finally:
            self._close_acl_pool()
            self.result_q.put(None)
        self._finish_writer('users', writer_status)

        logging.debug('Finished writing users')

    def _fill_groups(self, entries, with_properties, acl, is_highvalue):
        if acl and not self.disable_pooling:
            self._open_acl_pool()
        for entry in entries:
            self._process_group(entry, with_properties, acl, is_highvalue)

    def _process_group(self, entry, with_properties, acl, is_highvalue):
        resolved_entry = ADUtils.resolve_ad_entry(entry)
        try:
            sid = entry['attributes']['objectSid']
        except KeyError:
            logging.warning('Could not determine SID for group %s', ADUtils.get_entry_property(entry, 'distinguishedName', ''))
            return
        group = {
            "ObjectIdentifier": sid,
            "Properties": {
                "domain": self.addomain.domain.upper(),
                "domainsid": self.addomain.domain_object.sid,
                "highvalue": is_highvalue(sid),
                "name": resolved_entry['principal'],
                "distinguishedname": ADUtils.get_entry_property(entry, 'distinguishedName', '').upper()
            },
            "ContainedBy": None,
            "Members": [],
            "Aces": [],
            "HasSIDHistory": [],
            "IsDeleted": ADUtils.get_entry_property(entry, 'isDeleted', default=False)
        }
        if sid in ADUtils.WELLKNOWN_SIDS:
            group['ObjectIdentifier'] = '%s-%s' % (self.addomain.domain.upper(), sid)
        if with_properties:
            group['Properties']['admincount'] = ADUtils.get_entry_property(entry, 'adminCount', default=0) == 1
            group['Properties']['description'] = ADUtils.get_entry_property(entry, 'description')
            group['Properties']['samaccountname'] = ADUtils.get_entry_property(entry, 'sAMAccountName')
            whencreated = ADUtils.get_entry_property(entry, 'whencreated', default=0)
            if isinstance(whencreated, int):
                group['Properties']['whencreated'] = whencreated
            else:
                group['Properties']['whencreated'] = calendar.timegm(whencreated.timetuple())
            group['Properties']['sidhistory'] = [
                LDAP_SID(bsid).formatCanonical()
                for bsid in ADUtils.get_entry_property(entry, 'sIDHistory', [])
            ]
            for historysid in group['Properties']['sidhistory']:
                group['HasSIDHistory'].append(self.aceresolver.resolve_sid(historysid))
        members = ADUtils.get_entry_property(entry, 'member', default=[])
        if members is None:
            members = []
        elif isinstance(members, str):
            members = [members]
        if len(members) >= 100:
            logging.info('Resolving %d members of %s', len(members), group['Properties']['name'])
        for member in members:
            resolved_member = self.get_membership(member)
            if resolved_member:
                group['Members'].append(resolved_member)
        link_output = {
            "ObjectIdentifier": group['ObjectIdentifier'],
            "ObjectType": 'Group'
        }
        self.addomain.dncache[ADUtils.normalize_dn(ADUtils.get_entry_property(entry, 'distinguishedName'))] = link_output
        if acl:
            self._submit_acl(group, 'group', ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True))
        else:
            self.result_q.put(group)

    def enumerate_groups(self, timestamp="", fileNamePrefix=""):

        highvalue = ["S-1-5-32-544", "S-1-5-32-550", "S-1-5-32-549", "S-1-5-32-551", "S-1-5-32-548"]

        def is_highvalue(sid):
            if sid.endswith("-512") or sid.endswith("-516") or sid.endswith("-519"):
                return True
            if sid in highvalue:
                return True
            return False

        # Should we include extra properties in the query?
        with_properties = 'objectprops' in self.collect
        acl = 'acl' in self.collect
        filename = output_filename(fileNamePrefix, timestamp, 'groups.json')
        if not prepare_phase(self.resume, 'groups', filename, 'groups'):
            return
        self._search_mark = ldap_search_count()
        if self.addc.partition_ldap:
            self._collect(
                'groups', filename, 'groups',
                lambda prefix: self.addc.get_groups(include_properties=with_properties, acl=acl, guid_prefix=prefix),
                lambda found: self._fill_groups(found, with_properties, acl, is_highvalue),
                self.write_default_groups)
            return
        entries = self.addc.get_groups(include_properties=with_properties, acl=acl)

        logging.debug('Writing groups to file: %s', filename)

        # Use a separate queue for processing the results
        self.result_q = queue.Queue()
        writer_status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, 'groups', filename))

        if acl and not self.disable_pooling:
            self._open_acl_pool()

        try:
            for entry in entries:
                self._process_group(entry, with_properties, acl, is_highvalue)
            self.write_default_groups()
        finally:
            self._close_acl_pool()
            self.result_q.put(None)
        self._finish_writer('groups', writer_status)

        logging.debug('Finished writing groups')

    def _fill_computers(self, entries, acl):
        if acl and not self.disable_pooling:
            self._open_acl_pool()
        for entry in entries:
            self._process_computer(entry, acl)

    def _process_computer(self, entry, acl):
        if 'attributes' not in entry:
            return
        hostname = ADUtils.get_entry_property(entry, 'dNSHostName')
        samname = ADUtils.get_entry_property(entry, 'sAMAccountName')
        if not hostname:
            logging.debug('Invalid computer object without hostname: %s', samname)
            hostname = ''
        sid = ADUtils.get_entry_property(entry, 'objectSid', '')
        if isinstance(sid, (list, tuple)):
            sid = sid[0] if sid else ''
        if not sid:
            logging.warning('Skipping computer %s without objectSid', hostname or samname)
            return
        cobject = ADComputer(hostname=hostname, samname=samname, ad=self.addomain, addc=self.addc, objectsid=sid)
        cacheitem = {
            "ObjectIdentifier": sid,
            "ObjectType": "Computer",
        }
        dn = ADUtils.get_entry_property(entry, 'distinguishedName', '')
        if dn:
            self.addomain.dncache[ADUtils.normalize_dn(dn)] = cacheitem
        cache_name = hostname[0] if isinstance(hostname, (list, tuple)) and hostname else hostname
        host_key = str(cache_name).rstrip('.').lower() if cache_name else ''
        if host_key and sid:
            self.addomain.computersidcache.put(host_key, sid)
        if samname and sid:
            self.addomain.samobjectcache.put(str(samname).lower(), cacheitem)
        spns = ADUtils.get_entry_property(entry, 'servicePrincipalName', [])
        if isinstance(spns, str):
            spns = [spns]
        if spns and sid:
            for spn in spns:
                if spn:
                    self.addomain.spncache.put(str(spn).lower(), cacheitem)
        cobject.primarygroup = MembershipEnumerator.get_primary_membership(entry)
        computer = cobject.get_bloodhound_data(entry, self.collect, skip_acl=True)
        if acl:
            self._submit_acl(computer, 'computer', ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True))
        else:
            self.result_q.put(computer)

    def enumerate_computers_dconly(self,timestamp ="", fileNamePrefix=""):
        '''
        Enumerate computer objects. This function is only used if no
        collection was requested that required connecting to computers anyway.
        '''
        filename = output_filename(fileNamePrefix, timestamp, 'computers.json')
        if not prepare_phase(self.resume, 'computers', filename, 'computers'):
            return
        self._search_mark = ldap_search_count()
        with_properties = 'objectprops' in self.collect
        acl = 'acl' in self.collect
        if self.addc.partition_ldap:
            self._collect(
                'computers', filename, 'computers',
                lambda prefix: self.addc.get_computers(include_properties=with_properties, acl=acl, guid_prefix=prefix),
                lambda found: self._fill_computers(found, acl))
            return

        entries = self.addc.get_computers(include_properties=with_properties, acl=acl)

        logging.debug('Writing computers ACL to file: %s', filename)

        # Use a separate queue for processing the results
        self.result_q = queue.Queue()
        writer_status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, 'computers', filename))

        if acl and not self.disable_pooling:
            self._open_acl_pool()

        # This loops over the cached entries
        try:
            for entry in entries:
                self._process_computer(entry, acl)
        finally:
            self._close_acl_pool()
            self.result_q.put(None)
        self._finish_writer('computers', writer_status)

        logging.debug('Finished writing computers')

    def _fill_gpos(self, entries, with_properties, acl):
        if acl and not self.disable_pooling:
            self._open_acl_pool()
        for entry in entries:
            self._process_gpo(entry, with_properties, acl)

    def _process_gpo(self, entry, with_properties, acl):
        raw_guid = ADUtils.get_entry_property(entry, 'objectGUID', '')
        if not raw_guid or not isinstance(raw_guid, str):
            logging.warning('Could not determine GUID for GPO %s', ADUtils.get_entry_property(entry, 'distinguishedName', ''))
            return
        guid = raw_guid[1:-1].upper() if raw_guid.startswith('{') and raw_guid.endswith('}') else raw_guid.upper()
        gpo = {
            "ObjectIdentifier": guid,
            "Properties": {
                "domain": self.addomain.domain.upper(),
                "name": '%s@%s' % (ADUtils.get_entry_property(entry, 'displayName', '').upper(), self.addomain.domain.upper()),
                "distinguishedname": ADUtils.get_entry_property(entry, 'distinguishedName', '').upper(),
                "domainsid": self.addomain.domain_object.sid,
                "highvalue": False,
                "gpcpath": ADUtils.get_entry_property(entry, 'gPCFileSysPath', '').upper(),
            },
            "IsDeleted": False,
            "IsACLProtected": False,
            "Aces": [],
        }
        if with_properties:
            gpo["Properties"]["description"] = ADUtils.get_entry_property(entry, 'description', '')
            whencreated = ADUtils.get_entry_property(entry, 'whencreated', default=0)
            if isinstance(whencreated, int):
                gpo['Properties']['whencreated'] = whencreated
            else:
                gpo['Properties']['whencreated'] = calendar.timegm(whencreated.timetuple())
        link_output = {
            "ObjectIdentifier": gpo['ObjectIdentifier'],
            "ObjectType": "GPO",
        }
        self.addomain.dncache[ADUtils.normalize_dn(ADUtils.get_entry_property(entry, 'distinguishedName'))] = link_output
        if acl:
            self._submit_acl(gpo, 'gpo', ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True))
        else:
            self.result_q.put(gpo)

    def enumerate_gpos(self, timestamp ="", fileNamePrefix=""):
        filename = output_filename(fileNamePrefix, timestamp, 'gpos.json')
        if not prepare_phase(self.resume, 'gpos', filename, 'gpos'):
            return
        self._search_mark = ldap_search_count()

        with_properties = 'objectprops' in self.collect
        acl = 'acl' in self.collect
        if self.addc.partition_ldap:
            self._collect(
                'gpos', filename, 'gpos',
                lambda prefix: self.addc.get_gpos(include_properties=with_properties, acl=acl, guid_prefix=prefix),
                lambda found: self._fill_gpos(found, with_properties, acl))
            return
        entries = self.addc.get_gpos(include_properties=with_properties, acl=acl)

        logging.debug('Writing GPOs to file: %s', filename)

        # Use a separate queue for processing the results
        self.result_q = queue.Queue()
        writer_status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, 'gpos', filename))

        if acl and not self.disable_pooling:
            self._open_acl_pool()

        try:
            for entry in entries:
                self._process_gpo(entry, with_properties, acl)
        finally:
            self._close_acl_pool()
            self.result_q.put(None)
        self._finish_writer('gpos', writer_status)

        logging.debug('Finished writing GPO')

    def _process_ou(self, entry, with_properties, acl):
        raw_guid = ADUtils.get_entry_property(entry, 'objectGUID', '')
        if not raw_guid or not isinstance(raw_guid, str):
            logging.warning('Could not determine GUID for OU %s', ADUtils.get_entry_property(entry, 'distinguishedName', ''))
            return
        guid = raw_guid[1:-1].upper() if raw_guid.startswith('{') and raw_guid.endswith('}') else raw_guid.upper()
        ou = {
                "ObjectIdentifier": guid,
                "Properties": {
                    "domain": self.addomain.domain.upper(),
                    "name": '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(), self.addomain.domain.upper()),
                    "distinguishedname": ADUtils.get_entry_property(entry, 'distinguishedName', '').upper(),
                    "domainsid": self.addomain.domain_object.sid,
                    "highvalue": False,
                    # Ref: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpol/08090b22-bc16-49f4-8e10-f27a8fb16d18
                    "blocksinheritance": ADUtils.get_entry_property(entry, 'gPOptions', 0) == 1,
                },
                "IsDeleted": False,
                "IsACLProtected": False,
                "Aces": [],
                "Links": [],
                "ChildObjects": [],
                "GPOChanges": {
                    "AffectedComputers": [],
                    "DcomUsers": [],
                    "LocalAdmins": [],
                    "PSRemoteUsers": [],
                    "RemoteDesktopUsers": []
                },
        }

        
        if with_properties:
            ou["Properties"]["description"] = ADUtils.get_entry_property(entry, 'description')
            whencreated = ADUtils.get_entry_property(entry, 'whencreated', default=0)
            if isinstance(whencreated, int):
                ou['Properties']['whencreated'] = whencreated
            else:
                ou['Properties']['whencreated'] = calendar.timegm(whencreated.timetuple())
        
        for childentry in self.addc.get_childobjects(ou["Properties"]["distinguishedname"]):
            resolved_childentry = ADUtils.resolve_ad_entry(childentry)
            # Skip children with empty ID because it breaks ingestion
            if not resolved_childentry['objectid']:
                continue
            out_object = {
                "ObjectIdentifier":resolved_childentry['objectid'],
                "ObjectType":resolved_childentry['type']
            }
            ou["ChildObjects"].append(out_object)
        
        for gplink_dn, option in ADUtils.parse_gplink_string(ADUtils.get_entry_property(entry, 'gPLink', '')):
            if option == 0 or option == 2:
                link = dict()
                link['IsEnforced'] = option == 2
                try:
                    link['GUID'] = self.get_membership(gplink_dn.upper())['ObjectIdentifier']
                    if not link['GUID']:
                        continue
                    ou['Links'].append(link)
                except TypeError:
                    logging.warning('Could not resolve GPO link to {0}'.format(gplink_dn))
        
        # Create cache entry for links
        link_output = {
            "ObjectIdentifier": ou['ObjectIdentifier'],
            "ObjectType": 'OU'
        }
        self.addomain.dncache[ADUtils.normalize_dn(ADUtils.get_entry_property(entry, 'distinguishedName'))] = link_output

        # If we are enumerating ACLs, we break out of the loop here
        # this is because parsing ACLs is computationally heavy and therefor is done in subprocesses
        if acl:
            self._submit_acl(ou, 'organizational-unit', ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True))
        else:
            # Write it to the queue -> write to file in separate thread
            # this is solely for consistency with acl parsing, the performance improvement is probably minimal
            self.result_q.put(ou)

    def _process_container(self, entry, with_properties, acl):
        if ADUtils.is_filtered_container(ADUtils.get_entry_property(entry, 'distinguishedName')):
            return
        raw_guid = ADUtils.get_entry_property(entry, 'objectGUID', '')
        if not raw_guid or not isinstance(raw_guid, str):
            logging.warning('Could not determine GUID for container %s', ADUtils.get_entry_property(entry, 'distinguishedName', ''))
            return
        guid = raw_guid[1:-1].upper() if raw_guid.startswith('{') and raw_guid.endswith('}') else raw_guid.upper()
        container = {
                "ObjectIdentifier": guid,
                "Properties": {
                    "domain": self.addomain.domain.upper(),
                    "name": '%s@%s' % (ADUtils.get_entry_property(entry, 'name', '').upper(), self.addomain.domain.upper()),
                    "distinguishedname": ADUtils.get_entry_property(entry, 'distinguishedName', '').upper(),
                    "domainsid": self.addomain.domain_object.sid,
                    "highvalue": False,
                },
                "IsDeleted": False,
                "IsACLProtected": False,
                "ContainedBy": None,
                "Aces": [],
                "ChildObjects": [],
        }

        
        if with_properties:
            container["Properties"]["description"] = ADUtils.get_entry_property(entry, 'description', '')
            whencreated = ADUtils.get_entry_property(entry, 'whencreated', default=0)
            if isinstance(whencreated, int):
                container["Properties"]["whencreated"] = whencreated
            else:
                container["Properties"]["whencreated"] =  calendar.timegm(whencreated.timetuple())
        
        for childentry in self.addc.get_childobjects(container["Properties"]["distinguishedname"]):
            if ADUtils.is_filtered_container_child(ADUtils.get_entry_property(childentry, 'distinguishedName')):
                continue
            resolved_childentry = ADUtils.resolve_ad_entry(childentry)
            # Skip children with empty ID because it breaks ingestion
            if not resolved_childentry['objectid']:
                continue
            childobject = {
                "ObjectIdentifier":resolved_childentry['objectid'],
                "ObjectType":resolved_childentry['type']
            }
            container["ChildObjects"].append(childobject)
        
        # Create cache entry for links
        link_output = {
            "ObjectIdentifier": container['ObjectIdentifier'],
            "ObjectType": 'Container'
        }
        self.addomain.dncache[ADUtils.normalize_dn(ADUtils.get_entry_property(entry, 'distinguishedName'))] = link_output

        # If we are enumerating ACLs, we break out of the loop here
        # this is because parsing ACLs is computationally heavy and therefor is done in subprocesses
        if acl:
            self._submit_acl(container, 'container', ADUtils.get_entry_property(entry, 'nTSecurityDescriptor', raw=True))
        else:
            # Write it to the queue -> write to file in separate thread
            # this is solely for consistency with acl parsing, the performance improvement is probably minimal
            self.result_q.put(container)

    def _fill_ous(self, entries, with_properties, acl):
        if acl and not self.disable_pooling:
            self._open_acl_pool()
        for entry in entries:
            self._process_ou(entry, with_properties, acl)

    def _fill_containers(self, entries, with_properties, acl):
        if acl and not self.disable_pooling:
            self._open_acl_pool()
        for entry in entries:
            self._process_container(entry, with_properties, acl)

    def enumerate_ous(self, timestamp ="", fileNamePrefix=""):
        filename = output_filename(fileNamePrefix, timestamp, 'ous.json')
        if not prepare_phase(self.resume, 'ous', filename, 'ous'):
            return
        self._search_mark = ldap_search_count()
        with_properties = 'objectprops' in self.collect
        acl = 'acl' in self.collect
        if self.addc.partition_ldap:
            self._collect(
                'ous', filename, 'ous',
                lambda prefix: self.addc.get_ous(include_properties=with_properties, acl=acl, guid_prefix=prefix),
                lambda found: self._fill_ous(found, with_properties, acl))
            return
        entries = self.addc.get_ous(include_properties=with_properties, acl=acl)

        logging.debug('Writing OU to file: %s', filename)

        # Use a separate queue for processing the results
        self.result_q = queue.Queue()
        writer_status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, 'ous', filename))

        if acl and not self.disable_pooling:
            self._open_acl_pool()

        try:
            for entry in entries:
                self._process_ou(entry, with_properties, acl)
        finally:
            self._close_acl_pool()
            self.result_q.put(None)
        self._finish_writer('ous', writer_status)

        logging.debug('Finished writing OU')

    def enumerate_containers(self, timestamp ="", fileNamePrefix=""):
        filename = output_filename(fileNamePrefix, timestamp, 'containers.json')
        if not prepare_phase(self.resume, 'containers', filename, 'containers'):
            return
        self._search_mark = ldap_search_count()
        with_properties = 'objectprops' in self.collect
        acl = 'acl' in self.collect
        if self.addc.partition_ldap:
            self._collect(
                'containers', filename, 'containers',
                lambda prefix: self.addc.get_containers(include_properties=with_properties, acl=acl, guid_prefix=prefix),
                lambda found: self._fill_containers(found, with_properties, acl))
            return
        entries = self.addc.get_containers(include_properties=with_properties, acl=acl)

        logging.debug('Writing containers to file: %s', filename)

        # Use a separate queue for processing the results
        self.result_q = queue.Queue()
        writer_status = self._start_writer(OutputWorker.membership_write_worker, (self.result_q, 'containers', filename))

        if acl and not self.disable_pooling:
            self._open_acl_pool()

        try:
            for entry in entries:
                self._process_container(entry, with_properties, acl)
        finally:
            self._close_acl_pool()
            self.result_q.put(None)
        self._finish_writer('containers', writer_status)

        logging.debug('Finished writing containers')

    def parse_gmsa(self, user, entry):
        """
        Parse GMSA DACL which states which principals can read the managed password.
        """
        aces = parse_gmsa_acl(ADUtils.get_entry_property(entry, 'msDS-GroupMSAMembership', raw=True))
        if not aces:
            return
        processed_aces = self.aceresolver.resolve_aces(aces)
        user['Aces'].extend(processed_aces)

    def process_acldata(self, result):
        """
        Process ACLs that resulted from parsing with cstruct
        """
        data, aces = result
        # Parse aces
        data['Aces'] += self.aceresolver.resolve_aces(aces)
        self.result_q.put(data)

    def write_default_users(self):
        """
        Write built-in users to users.json file
        """

        domainsid = self.addomain.domain_object.sid
        domainname = self.addomain.domain.upper()

        user = {
            "AllowedToDelegate": [],
            "ObjectIdentifier": "%s-S-1-5-20" % domainname,
            "PrimaryGroupSID": None,
            "Properties": {
                "domain": domainname,
                "domainsid": self.addomain.domain_object.sid,
                "name": "NT AUTHORITY@%s" % domainname,
                "highvalue": False,
            },
            "Aces": [],
            "SPNTargets": [],
            "HasSIDHistory": [],
            "IsDeleted": False,
            "ContainedBy": None,
            "IsACLProtected": False,
        }
        self._emit(user)


    def write_default_groups(self):
        """
        Put default groups in the groups.json file
        """

        # Domain controllers
        rootdomain = self.addc.get_root_domain().upper()
        entries = self.addc.get_domain_controllers()

        group = {
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
            "ObjectIdentifier": "%s-S-1-5-9" % rootdomain,
            "Properties": {
                "domain": rootdomain.upper(),
                "name": "ENTERPRISE DOMAIN CONTROLLERS@%s" % rootdomain,
            },
            "Members": [],
            "Aces": []
        }
        for entry in entries:
            resolved_entry = ADUtils.resolve_ad_entry(entry)
            memberdata = {
                "ObjectIdentifier": resolved_entry['objectid'],
                "ObjectType": ADUtils.normalize_object_type(resolved_entry['type'])
            }
            group["Members"].append(memberdata)
        self._emit(group)

        domainsid = self.addomain.domain_object.sid
        domainname = self.addomain.domain.upper()

        # Everyone
        evgroup = {
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
            "ObjectIdentifier": "%s-S-1-1-0" % domainname,
            "Properties": {
                "domain": domainname,
                "domainsid": self.addomain.domain_object.sid,
                "name": "EVERYONE@%s" % domainname,
            },
            "Members": [],
            "Aces": []
        }
        self._emit(evgroup)

        # Authenticated users
        augroup = {
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
            "ObjectIdentifier": "%s-S-1-5-11" % domainname,
            "Properties": {
                "domain": domainname,
                "domainsid": self.addomain.domain_object.sid,
                "name": "AUTHENTICATED USERS@%s" % domainname,
            },
            "Members": [],
            "Aces": []
        }
        self._emit(augroup)

        # Interactive
        iugroup = {
            "IsDeleted": False,
            "IsACLProtected": False,
            "ContainedBy": None,
            "ObjectIdentifier": "%s-S-1-5-4" % domainname,
            "Properties": {
                "domain": domainname,
                "domainsid": self.addomain.domain_object.sid,
                "name": "INTERACTIVE@%s" % domainname,
            },
            "Members": [],
            "Aces": []
        }
        self._emit(iugroup)

    def do_container_collection(self, timestamp="", fileNamePrefix=""):
        self.enumerate_gpos(timestamp, fileNamePrefix)
        self.enumerate_ous(timestamp, fileNamePrefix)
        self.enumerate_containers(timestamp, fileNamePrefix)

    def enumerate_memberships(self, timestamp="", fileNamePrefix=""):
        """
        Run appropriate enumeration tasks
        """
        hydrate_dn_cache(self.addomain, fileNamePrefix, timestamp)
        # In DCOnly mode, collect computers before users and groups so dncache,
        # computersidcache, samobjectcache, and spncache are populated locally
        # before group membership and constrained delegation resolution.
        if not ('localadmin' in self.collect
                or 'session' in self.collect
                or 'loggedon' in self.collect
                or 'experimental' in self.collect
                or 'rdp' in self.collect
                or 'dcom' in self.collect
                or 'psremote' in self.collect):
            self.enumerate_computers_dconly(timestamp, fileNamePrefix)
        self.enumerate_users(timestamp, fileNamePrefix)
        self.enumerate_groups(timestamp, fileNamePrefix)
        if 'container' in self.collect:
            self.do_container_collection(timestamp, fileNamePrefix)

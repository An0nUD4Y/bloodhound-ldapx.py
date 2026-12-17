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
import queue
import threading
import logging
import traceback
import codecs
from impacket.dcerpc.v5.rpcrt import DCERPCException
from bloodhound.enumeration.outputworker import OutputWorker
from bloodhound.enumeration.resume import finish_phase, output_filename, prepare_phase
from bloodhound.enumeration.memberships import MembershipEnumerator
from bloodhound.ad.computer import ADComputer
from bloodhound.ad.utils import ADUtils, ldap_search_count, call_host

class ComputerEnumerator(MembershipEnumerator):
    """
    Class to enumerate computers in the domain.
    Contains the threading logic and workers which will call the collection
    methods from the bloodhound.ad module.

    This class extends the MembershipEnumerator class just to inherit the
    membership lookup functions which are also needed for computers.
    """
    def __init__(self, addomain, addc, collect, do_gc_lookup=True, computerfile="", exclude_dcs=False):
        """
        Computer enumeration. Enumerates all computers in the given domain.
        Every domain enumerated will get its own instance of this class.
        """
        self.addomain = addomain
        self.addc = addc
        # blocklist and allowlist are only used for debugging purposes
        self.blocklist = []
        self.allowlist = []
        self.do_gc_lookup = do_gc_lookup
        # Store collection methods specified
        self.collect = collect
        self.exclude_dcs = exclude_dcs
        self.resume = None
        if computerfile:
            logging.info('Limiting enumeration to FQDNs in %s', computerfile)
            with codecs.open(computerfile, 'r', 'utf-8') as cfile:
                for line in cfile:
                    host = line.strip().lower()
                    if host:
                        self.allowlist.append(host)

    def enumerate_computers(self, computers, num_workers=10, timestamp="", fileNamePrefix=""):
        """
            Enumerates the computers in the domain. Is threaded, you can specify the number of workers.
            Will spawn threads to resolve computers and enumerate the information.
        """
        if num_workers < 1:
            logging.error('Number of workers must be at least 1, got %d', num_workers)
            return

        filename = output_filename(fileNamePrefix, timestamp, 'computers.json')
        if not prepare_phase(self.resume, 'hosts', filename, 'computers'):
            return
        started = ldap_search_count()

        process_queue = queue.Queue()

        result_q = queue.Queue()
        writer_status = []

        def run_writer():
            try:
                writer_status.append(OutputWorker.write_worker(result_q, filename))
            except Exception:
                logging.exception('Failed while writing collection output')
                writer_status.append(False)

        results_worker = threading.Thread(target=run_writer)
        results_worker.daemon = True
        results_worker.start()
        logging.info('Starting computer enumeration with %d workers', num_workers)
        if len(computers) / num_workers > 500:
            logging.info('The workload seems to be rather large. Consider increasing the number of workers.')
        for _ in range(0, num_workers):
            thread = threading.Thread(target=self.work, args=(process_queue, result_q))
            thread.daemon = True
            thread.start()

        for _, computer in computers.items():
            if not 'attributes' in computer:
                continue

            # if 'dNSHostName' not in computer['attributes']:
            #     continue

            hostname = ADUtils.get_entry_property(computer, 'dNSHostName')
            samname = computer['attributes']['sAMAccountName']
            if not hostname:
                logging.debug('Invalid computer object without hostname: %s', samname)
                hostname = ''

            # Check if filtering
            if hostname in self.blocklist:
                logging.info('Skipping computer: %s (blocklisted)', hostname)
                continue
            if len(self.allowlist) > 0 and hostname.lower() not in self.allowlist:
                logging.debug('Skipping computer: %s (not allowlisted)', hostname)
                continue

            process_queue.put((hostname, samname, computer))
        process_queue.join()
        result_q.put(None)
        result_q.join()
        results_worker.join()
        finish_phase(self.resume, 'hosts', writer_status)
        logging.info('hosts: %d LDAP searches', ldap_search_count() - started)

    def process_computer(self, hostname, samname, objectsid, entry, results_q):
        """
            Processes a single computer, pushes the results of the computer to the given queue.
        """
        logging.debug('Querying computer: %s', hostname)
        c = ADComputer(hostname=hostname, samname=samname, ad=self.addomain, addc=self.addc, objectsid=objectsid)
        c.primarygroup = self.get_primary_membership(entry)
        if hostname and (not self.exclude_dcs or not ADUtils.is_dc(entry)) and c.try_connect():
            try:
                sessions = None
                loggedon = None
                registry_sessions = None
                services = []
                tasks = []

                if 'session' in self.collect:
                    try:
                        sessions = call_host(c.rpc_get_sessions)
                        if sessions is not None:
                            c.collected['session'] = True
                    except DCERPCException as e:
                        logging.warning('Session enumeration failed on %s: %s', hostname, e)

                for method, rid, target_list in (
                    ('localadmin', 544, c.admins),
                    ('rdp', 555, c.rdp),
                    ('dcom', 562, c.dcom),
                    ('psremote', 580, c.psremote),
                ):
                    if method in self.collect:
                        try:
                            unresolved = call_host(c.rpc_get_group_members, rid, target_list)
                            if unresolved is not None:
                                c.collected[method] = True
                                c.rpc_resolve_sids(unresolved, target_list)
                        except DCERPCException as e:
                            logging.warning('Group (%s) enumeration failed on %s: %s', method, hostname, e)

                if 'loggedon' in self.collect:
                    try:
                        loggedon = call_host(c.rpc_get_loggedon)
                        if loggedon is not None:
                            c.collected['loggedon'] = True
                    except DCERPCException as e:
                        logging.warning('LoggedOn enumeration failed on %s: %s', hostname, e)
                    try:
                        registry_sessions = call_host(c.rpc_get_registry_sessions)
                        if registry_sessions is not None:
                            c.collected['registry_sessions'] = True
                    except DCERPCException as e:
                        logging.warning('Registry session enumeration failed on %s: %s', hostname, e)

                if 'experimental' in self.collect:
                    try:
                        services = call_host(c.rpc_get_services) or []
                    except DCERPCException as e:
                        logging.warning('Service enumeration failed on %s: %s', hostname, e)
                    try:
                        tasks = call_host(c.rpc_get_schtasks) or []
                    except DCERPCException as e:
                        logging.warning('Scheduled task enumeration failed on %s: %s', hostname, e)

                c.rpc_close()
                # c.rpc_get_domain_trusts()

                if sessions is None:
                    sessions = []

                # Should we use the GC?
                use_gc = self.addomain.num_domains > 1 and self.do_gc_lookup

                # Process found sessions
                for ses in sessions:
                    # For every session, resolve the SAM name in the GC if needed
                    domain = self.addomain.domain
                    try:
                        users = self.addomain.samcache.get(ses['user'])
                    except KeyError:
                        # Look up the SAM name in the GC
                        entries = self.addomain.objectresolver.resolve_samname(ses['user'], use_gc=use_gc)
                        if entries is not None:
                            users = [user['attributes']['objectSid'] for user in entries if 'objectSid' in user.get('attributes', {})]
                        if entries is None or users == []:
                            logging.warning('Failed to resolve SAM name %s in current forest', ses['user'])
                            continue
                        self.addomain.samcache.put(ses['user'], users)

                    # Resolve the IP to obtain the host the session is from
                    try:
                        target = self.addomain.dnscache.get(ses['source'])
                    except KeyError:
                        target = ADUtils.ip2host(ses['source'], self.addomain.dnsresolver, self.addomain.dns_tcp)

                        # not resolved using dns - resolve using SMB/RPC NTLM
                        if target == ses['source']:
                            target = ADUtils.get_ntlm_hostname(ses['source'])

                        # if target == ses['source']: # not resolved yet!
                        #     target = ADUtils.rpc_get_hostname(ses['source'], self.addomain.auth)

                        # Even if the result is the IP (aka could not resolve PTR) we still cache
                        # it since this result is unlikely to change during this run
                        self.addomain.dnscache.put_single(ses['source'], target)
                    if ':' in target:
                        # IPv6 address, not very useful
                        continue
                    if '.' not in target:
                        logging.debug('Resolved target does not look like an IP or domain. Assuming hostname: %s', target)
                        target = '%s.%s' % (target, domain)
                    # Resolve target hostname (fall back to GC/LDAP for cross-domain hosts)
                    target_key = target.rstrip('.').lower()
                    try:
                        hostsid = self.addomain.computersidcache.get(target_key)
                    except KeyError:
                        hostsid = None
                        host_entry = self.addomain.objectresolver.resolve_dnshostname(target_key, use_gc=use_gc)
                        if host_entry is not None:
                            hostsid = ADUtils.get_entry_property(host_entry, 'objectSid')
                        self.addomain.computersidcache.put(target_key, hostsid)
                    if not hostsid:
                        logging.warning('Could not resolve hostname to SID: %s', target)
                        continue

                    # Put the result on the results queue.
                    for user in users:
                        c.sessions.append({'ComputerSID':hostsid, 'UserSID':user})
                if loggedon is None:
                    loggedon = []

                def _resolve_domain_user(uname, udomain):
                    fupn = '%s@%s' % (uname.upper(), udomain.upper())
                    try:
                        return self.addomain.samcache.get(fupn)
                    except KeyError:
                        found = []
                        entries = self.addomain.objectresolver.resolve_samname(uname, use_gc=use_gc)
                        if entries is not None:
                            for resolved_user in entries:
                                edn = ADUtils.get_entry_property(resolved_user, 'distinguishedName', '')
                                edom = ADUtils.ldap2domain(edn).lower()
                                sid = ADUtils.get_entry_property(resolved_user, 'objectSid')
                                if not sid:
                                    continue
                                if edom == udomain.lower():
                                    found = [sid]
                                    break
                                logging.debug('Skipping resolved user %s since domain does not match (%s != %s)', edn, edom, udomain.lower())
                        self.addomain.samcache.put(fupn, found)
                        return found

                # Put the logged on users on the queue too
                for user, userdomain in loggedon:
                    users = _resolve_domain_user(user, userdomain)
                    if not users:
                        logging.warning('Failed to resolve SAM name %s@%s in current forest', user, userdomain)
                        continue
                    for resultuser in users:
                        c.loggedon.append({'ComputerSID':objectsid, 'UserSID':resultuser})

                if registry_sessions is None:
                    registry_sessions = []

                # Process found registry sessions
                for ses in registry_sessions:
                    c.registry_sessions.append({'ComputerSID':objectsid, 'UserSID':ses['user']})
    
                # Process Tasks
                for taskuser in tasks:
                    c.loggedon.append({'ComputerSID':objectsid, 'UserSID':taskuser})

                # Process Services (supports both UPN user@domain and DOMAIN\user)
                for serviceuser in services:
                    if '@' in serviceuser:
                        try:
                            user = self.addomain.sidcache.get(serviceuser)
                        except KeyError:
                            userentry = self.addomain.objectresolver.resolve_upn(serviceuser, use_gc=self.do_gc_lookup)
                            user = ADUtils.get_entry_property(userentry, 'objectSid') if userentry is not None else None
                            self.addomain.sidcache.put(serviceuser, user)
                        if not user:
                            logging.warning('Failed to resolve Service UPN %s in current forest', serviceuser)
                            continue
                        logging.debug('Resolved Service UPN to SID: %s', user)
                        c.loggedon.append({'ComputerSID':objectsid, 'UserSID':user})
                    elif '\\' in serviceuser:
                        svc_domain, svc_user = serviceuser.split('\\', 1)
                        domain_entry = self.addomain.get_domain_by_name(svc_domain)
                        if domain_entry is not None:
                            svc_domain = ADUtils.ldap2domain(domain_entry['attributes']['distinguishedName'])
                        users = _resolve_domain_user(svc_user, svc_domain)
                        if not users:
                            logging.warning('Failed to resolve Service account %s in current forest', serviceuser)
                            continue
                        for resultuser in users:
                            logging.debug('Resolved Service account %s to SID: %s', serviceuser, resultuser)
                            c.loggedon.append({'ComputerSID':objectsid, 'UserSID':resultuser})

            except DCERPCException:
                logging.debug(traceback.format_exc())
                logging.warning('Querying computer failed: %s', hostname)
                c.permanentfailure = True
            except Exception as e:
                logging.error('Unhandled exception in computer %s processing: %s', hostname, str(e))
                logging.info(traceback.format_exc())
                c.permanentfailure = True
            finally:
                try:
                    c.rpc_close()
                except Exception:
                    pass
            try:
                results_q.put(('computer', c.get_bloodhound_data(entry, self.collect)))
            except Exception as e:
                logging.error('Unhandled exception in computer %s processing: %s', hostname, str(e))
                logging.info(traceback.format_exc())
        else:
            c.permanentfailure = True
            # Write the info we have to the file regardless
            try:
                results_q.put(('computer', c.get_bloodhound_data(entry, self.collect)))
            except Exception as e:
                logging.error('Unhandled exception in computer %s processing: %s', hostname, str(e))
                logging.info(traceback.format_exc())

    def work(self, process_queue, results_q):
        """
            Work function, will obtain work from the given queue and will push results on the results_q.
        """
        logging.debug('Start working')

        while True:
            hostname, samname, entry = process_queue.get()
            try:
                try:
                    objectsid = entry['attributes']['objectSid']
                except KeyError:
                    logging.warning('Skipping computer %s without objectSid', hostname or samname)
                    continue
                logging.info('Querying computer: %s', hostname)
                self.process_computer(hostname, samname, objectsid, entry, results_q)
            except Exception as e:
                logging.error('Unhandled exception in computer %s processing: %s', hostname, str(e))
                logging.info(traceback.format_exc())
            finally:
                process_queue.task_done()

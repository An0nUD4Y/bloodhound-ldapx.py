####################
#
# Copyright (c) 2026 Whispergate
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

"""
ADCS (Active Directory Certificate Services) enumeration module for BloodHound.py.

Enumerates PKI objects from AD and produces BloodHound CE v6 compatible JSON files:
  - certtemplates.json
  - enterprisecas.json
  - rootcas.json
  - aiacas.json
  - ntauthstores.json

Searches go through ADDC.search, so obfuscation, LDAP waits, LDAPS, and SOCKS
apply. These searches are not split by --partition-ldap. Each output file is
one resume phase and is published only after the JSON footer is written.
"""

import datetime
import logging
import json
import os
import hashlib
import calendar
from io import BytesIO
from uuid import UUID

from asn1crypto import x509 as asn1_x509
from impacket.uuid import string_to_bin
from ldap3 import BASE
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.dn import parse_dn

from bloodhound.ad.utils import ADUtils, AceResolver, ldap_search_count
from bloodhound.enumeration.acls import (
    SecurityDescriptor, ACE, ACCESS_MASK, ACCESS_ALLOWED_OBJECT_ACE,
    ace_applies, build_relation, check_owner_rights_aces,
)
from bloodhound.enumeration.resume import (
    finish_phase, output_filename, phase_part_paths, prepare_phase, valid_phase_count,
)

# ---------------------------------------------------------------------------
# ADCS-specific extended right GUIDs
# ---------------------------------------------------------------------------
ADCS_EXTRIGHTS = {
    "Enroll": string_to_bin("0e10c968-78fb-11d2-90d4-00c04f79dc55"),
    "AutoEnroll": string_to_bin("a05b8cc2-17bc-4802-a710-e7c15ab866a2"),
}

# Property GUIDs for ADCS write-property checks
ADCS_PROPERTY_GUIDS = {
    "msPKI-Enrollment-Flag": string_to_bin("d15ef7d8-f226-46db-ae79-b34e560bd12c"),
    "msPKI-Certificate-Name-Flag": string_to_bin("ea1dddc4-60ff-416e-8cc0-17cee534bce7"),
}

# ---------------------------------------------------------------------------
# Certificate Name Flag bits
# ---------------------------------------------------------------------------
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT            = 0x00000001
CT_FLAG_ADD_EMAIL                            = 0x00000002
CT_FLAG_ADD_OBJ_GUID                        = 0x00000004
CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME = 0x00000008
CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS       = 0x00400000
CT_FLAG_SUBJECT_ALT_REQUIRE_DIRECTORY_GUID   = 0x01000000
CT_FLAG_SUBJECT_ALT_REQUIRE_UPN              = 0x02000000
CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL            = 0x04000000
CT_FLAG_SUBJECT_ALT_REQUIRE_DNS              = 0x08000000
CT_FLAG_SUBJECT_ALT_REQUIRE_SPN              = 0x00000800
CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN            = 0x10000000
CT_FLAG_SUBJECT_REQUIRE_EMAIL                = 0x20000000
CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME          = 0x40000000
CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH       = 0x80000000

CERT_NAME_FLAGS = {
    CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT: "ENROLLEE_SUPPLIES_SUBJECT",
    CT_FLAG_ADD_EMAIL: "ADD_EMAIL",
    CT_FLAG_ADD_OBJ_GUID: "ADD_OBJ_GUID",
    CT_FLAG_OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME: "OLD_CERT_SUPPLIES_SUBJECT_AND_ALT_NAME",
    CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS: "SUBJECT_ALT_REQUIRE_DOMAIN_DNS",
    CT_FLAG_SUBJECT_ALT_REQUIRE_DIRECTORY_GUID: "SUBJECT_ALT_REQUIRE_DIRECTORY_GUID",
    CT_FLAG_SUBJECT_ALT_REQUIRE_UPN: "SUBJECT_ALT_REQUIRE_UPN",
    CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL: "SUBJECT_ALT_REQUIRE_EMAIL",
    CT_FLAG_SUBJECT_ALT_REQUIRE_DNS: "SUBJECT_ALT_REQUIRE_DNS",
    CT_FLAG_SUBJECT_ALT_REQUIRE_SPN: "SUBJECT_ALT_REQUIRE_SPN",
    CT_FLAG_SUBJECT_REQUIRE_DNS_AS_CN: "SUBJECT_REQUIRE_DNS_AS_CN",
    CT_FLAG_SUBJECT_REQUIRE_EMAIL: "SUBJECT_REQUIRE_EMAIL",
    CT_FLAG_SUBJECT_REQUIRE_COMMON_NAME: "SUBJECT_REQUIRE_COMMON_NAME",
    CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH: "SUBJECT_REQUIRE_DIRECTORY_PATH",
}

# ---------------------------------------------------------------------------
# Enrollment Flag bits
# ---------------------------------------------------------------------------
CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS            = 0x00000002
CT_FLAG_PUBLISH_TO_KRA_CONTAINER     = 0x00000004
CT_FLAG_PUBLISH_TO_DS                = 0x00000008
CT_FLAG_AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE = 0x00000010
CT_FLAG_AUTO_ENROLLMENT              = 0x00000020
CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT = 0x00000040
CT_FLAG_NO_SECURITY_EXTENSION        = 0x00080000

ENROLLMENT_FLAGS = {
    CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS: "INCLUDE_SYMMETRIC_ALGORITHMS",
    CT_FLAG_PEND_ALL_REQUESTS: "PEND_ALL_REQUESTS",
    CT_FLAG_PUBLISH_TO_KRA_CONTAINER: "PUBLISH_TO_KRA_CONTAINER",
    CT_FLAG_PUBLISH_TO_DS: "PUBLISH_TO_DS",
    CT_FLAG_AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE: "AUTO_ENROLLMENT_CHECK_USER_DS_CERTIFICATE",
    CT_FLAG_AUTO_ENROLLMENT: "AUTO_ENROLLMENT",
    CT_FLAG_PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT: "PREVIOUS_APPROVAL_VALIDATE_REENROLLMENT",
    CT_FLAG_NO_SECURITY_EXTENSION: "NO_SECURITY_EXTENSION",
}

# ---------------------------------------------------------------------------
# Enterprise CA flags
# ---------------------------------------------------------------------------
CA_FLAG_SUPPORTS_NT_AUTHENTICATION   = 0x00000002
CA_FLAG_CA_SERVERTYPE_ADVANCED       = 0x00000001
CA_FLAG_NO_TEMPLATE_SUPPORT          = 0x00000004

CA_FLAGS = {
    CA_FLAG_CA_SERVERTYPE_ADVANCED: "CA_SERVERTYPE_ADVANCED",
    CA_FLAG_SUPPORTS_NT_AUTHENTICATION: "SUPPORTS_NT_AUTHENTICATION",
    CA_FLAG_NO_TEMPLATE_SUPPORT: "NO_TEMPLATE_SUPPORT",
}

# ---------------------------------------------------------------------------
# Authentication EKU OIDs
# ---------------------------------------------------------------------------
AUTH_EKUS = {
    "1.3.6.1.5.5.7.3.2",       # Client Authentication
    "1.3.6.1.4.1.311.20.2.2",  # Smart Card Logon
    "1.3.6.1.5.2.3.4",         # PKINIT Client Auth
    "2.5.29.37.0",              # Any Purpose
}


# ===========================================================================
# Helper functions
# ===========================================================================

def _as_int(value, default=0):
    """First integer in an LDAP value. Booleans are not integers here."""
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, (list, tuple)):
        return _as_int(value[0], default) if value else default
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = bytes(value).decode('utf-8', 'replace').strip()
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _as_uint32(value):
    return _as_int(value, 0) & 0xFFFFFFFF


def _flags_to_str(value, flag_map):
    """Convert an integer bitmask to a comma-separated flag names string."""
    value = _as_uint32(value)
    names = []
    for bit, name in sorted(flag_map.items()):
        if value & bit:
            names.append(name)
    return ", ".join(names) if names else "NONE"


def _seconds_to_span(seconds):
    seconds = abs(int(seconds))
    if seconds == 0:
        return "0 seconds"
    if seconds >= 31536000 and seconds % 31536000 == 0:
        n = seconds // 31536000
        return "%d year%s" % (n, "s" if n > 1 else "")
    if seconds >= 604800 and seconds % 604800 == 0:
        n = seconds // 604800
        return "%d week%s" % (n, "s" if n > 1 else "")
    if seconds >= 86400 and seconds % 86400 == 0:
        n = seconds // 86400
        return "%d day%s" % (n, "s" if n > 1 else "")
    if seconds >= 3600 and seconds % 3600 == 0:
        n = seconds // 3600
        return "%d hour%s" % (n, "s" if n > 1 else "")
    return "%d second%s" % (seconds, "s" if seconds > 1 else "")


def _filetime_to_span(raw):
    """
    Convert a pKIExpirationPeriod / pKIOverlapPeriod value into a span.

    Active Directory stores this as a negative 100-nanosecond FILETIME.
    ldap3 may hand it back as 8 raw bytes, an int, or a timedelta.
    """
    if isinstance(raw, (list, tuple)):
        raw = raw[0] if raw else None
    if isinstance(raw, datetime.timedelta):
        return _seconds_to_span(int(abs(raw.total_seconds())))
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    elif isinstance(raw, bytearray):
        raw = bytes(raw)
    if isinstance(raw, bytes) and len(raw) == 8:
        total = abs(int.from_bytes(raw, 'little', signed=True))
        return _seconds_to_span(total // 10_000_000)
    if isinstance(raw, str):
        try:
            raw = int(raw.strip())
        except ValueError:
            return "0 seconds"
    if isinstance(raw, int) and not isinstance(raw, bool):
        return _seconds_to_span(abs(raw) // 10_000_000)
    return "0 seconds"


def _format_guid(raw_guid):
    """Format an objectGUID from ldap3 to an uppercase string without braces."""
    if isinstance(raw_guid, (list, tuple)):
        raw_guid = raw_guid[0] if raw_guid else None
    if isinstance(raw_guid, memoryview):
        raw_guid = raw_guid.tobytes()
    elif isinstance(raw_guid, bytearray):
        raw_guid = bytes(raw_guid)
    if isinstance(raw_guid, bytes):
        if len(raw_guid) != 16:
            return ""
        return str(UUID(bytes_le=raw_guid)).upper()
    if isinstance(raw_guid, UUID):
        return str(raw_guid).upper()
    if raw_guid is None:
        return ""
    text = str(raw_guid).strip().strip("{}")
    if len(text) == 36:
        return text.upper()
    return ""


def _as_guid_bytes(value):
    if isinstance(value, memoryview):
        value = value.tobytes()
    if isinstance(value, str):
        value = value.encode('latin-1')
    value = bytes(value)
    return value


def _same_guid(left, right):
    """Compare an ACE object-type field with a GUID from string_to_bin."""
    try:
        left_b = _as_guid_bytes(left)
        right_b = _as_guid_bytes(right)
    except (TypeError, ValueError, UnicodeEncodeError):
        return False
    return len(left_b) == 16 and left_b == right_b


def _sd_bytes(raw):
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    if isinstance(raw, memoryview):
        raw = raw.tobytes()
    elif isinstance(raw, bytearray):
        raw = bytes(raw)
    if isinstance(raw, bytes) and raw:
        return raw
    return None


def _unescape_dn_value(value):
    """Turn an LDAP DN value into the attribute text, including escaped commas."""
    raw = bytearray()
    text = str(value)
    index = 0
    while index < len(text):
        if text[index] == "\\" and index + 1 < len(text):
            pair = text[index + 1:index + 3]
            if len(pair) == 2 and all(char in "0123456789abcdefABCDEF" for char in pair):
                raw.append(int(pair, 16))
                index += 3
                continue
            raw.extend(text[index + 1].encode("utf-8"))
            index += 2
            continue
        raw.extend(text[index].encode("utf-8"))
        index += 1
    return raw.decode("utf-8", "replace")


def _cn_from_dn(dn):
    if not dn:
        return ""
    try:
        parts = parse_dn(dn)
        if parts and parts[0][0].upper() == "CN":
            return _unescape_dn_value(parts[0][1])
    except Exception:
        pass
    parent = _parent_dn(dn)
    rdn = str(dn)[:-(len(parent) + 1)] if parent else str(dn)
    if rdn.upper().startswith("CN="):
        return _unescape_dn_value(rdn[3:])
    return ""


def _cert_thumbprint(der_bytes):
    """Return uppercase hex SHA-1 thumbprint for a DER-encoded certificate."""
    if isinstance(der_bytes, memoryview):
        der_bytes = der_bytes.tobytes()
    elif isinstance(der_bytes, bytearray):
        der_bytes = bytes(der_bytes)
    if isinstance(der_bytes, bytes) and len(der_bytes) > 0:
        return hashlib.sha1(der_bytes).hexdigest().upper()
    return ""


def _der_tlv(buf, offset):
    """One DER element as (tag, value_start, value_end)."""
    if offset >= len(buf):
        return None
    tag = buf[offset]
    index = offset + 1
    if index >= len(buf):
        return None
    length = buf[index]
    index += 1
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or index + count > len(buf):
            return None
        length = int.from_bytes(buf[index:index + count], "big")
        index += count
    end = index + length
    if length < 0 or end > len(buf):
        return None
    return tag, index, end


def _is_certificate(raw):
    """True when the bytes are a certificate, not only a well-formed header."""
    try:
        cert = asn1_x509.Certificate.load(raw)
        tbs = cert.native["tbs_certificate"]
    except Exception:
        return False
    return isinstance(tbs, dict) and "serial_number" in tbs


def _certs_in_pair(raw):
    """
    Certificate encodings inside a crossCertificatePair value.

    The attribute is a CertificatePair, not a certificate. Each side is an
    explicitly tagged certificate, and the thumbprint is the certificate bytes
    as stored. A value that is already one certificate is accepted too.
    The pair wrapper itself is not hashed.
    """
    raw = _der_bytes(raw)
    if not raw:
        return []
    outer = _der_tlv(raw, 0)
    if outer and outer[0] == 0x30 and outer[2] == len(raw):
        first = _der_tlv(raw, outer[1])
        if first and first[0] == 0x30 and _is_certificate(raw):
            return [raw]
        found = []
        offset = outer[1]
        while offset < outer[2]:
            child = _der_tlv(raw, offset)
            if not child:
                break
            tag, start, end = child
            if tag in (0xA0, 0xA1):
                body = bytes(raw[start:end])
                if _is_certificate(body):
                    found.append(body)
            offset = end
        if found:
            return found
    if _is_certificate(raw):
        return [raw]
    return []


def _der_bytes(value):
    if isinstance(value, memoryview):
        value = value.tobytes()
    elif isinstance(value, bytearray):
        value = bytes(value)
    if isinstance(value, bytes) and value:
        return value
    return None


def _parse_basic_constraints(der_bytes):
    """
    Parse basic constraints from a DER certificate.
    Returns (has_path_length_constraint, path_length), matching .NET
    X509BasicConstraintsExtension.HasPathLengthConstraint / PathLengthConstraint.
    """
    der_bytes = _der_bytes(der_bytes)
    if not der_bytes:
        return False, 0
    try:
        cert = asn1_x509.Certificate.load(der_bytes)
        extensions = cert['tbs_certificate']['extensions']
        if extensions is None or extensions.native is None:
            return False, 0
        for ext in extensions:
            if ext['extn_id'].dotted != '2.5.29.19':
                continue
            bc = ext['extn_value'].parsed
            if not bool(bc['ca'].native):
                return False, 0
            path_len = bc['path_len_constraint'].native
            if path_len is not None:
                return True, int(path_len)
            return False, 0
    except Exception:
        pass
    return False, 0


def _cert_chain_info(der_bytes):
    """
    Extract X.509 issuer/subject/SKI/AKI metadata for building BloodHound CE
    certificate chains across Root, AIA, and Enterprise CAs.
    """
    der_bytes = _der_bytes(der_bytes)
    if not der_bytes:
        return None
    thumbprint = _cert_thumbprint(der_bytes)
    if not thumbprint:
        return None
    try:
        cert = asn1_x509.Certificate.load(der_bytes)
        tbs = cert['tbs_certificate']
        subject = tbs['subject'].dump()
        issuer = tbs['issuer'].dump()
        ski = cert.key_identifier
        aki = cert.authority_key_identifier
        not_after = None
        try:
            not_after = tbs['validity']['not_after'].native
        except Exception:
            pass
        is_self_signed = (subject == issuer) and (not aki or not ski or aki == ski)
        return {
            'thumbprint': thumbprint,
            'subject': subject,
            'issuer': issuer,
            'ski': bytes(ski) if ski else None,
            'aki': bytes(aki) if aki else None,
            'not_after': not_after,
            'is_self_signed': is_self_signed,
        }
    except Exception:
        return {
            'thumbprint': thumbprint,
            'subject': None,
            'issuer': None,
            'ski': None,
            'aki': None,
            'not_after': None,
            'is_self_signed': True,
        }


def _find_parent_cert(curr, cert_pool, seen):
    if not curr or not curr.get('issuer'):
        return None
    issuer = curr['issuer']
    aki = curr.get('aki')
    ski_matches = []
    dn_matches = []
    for tp, cand in cert_pool.items():
        if tp in seen or cand.get('subject') != issuer:
            continue
        if aki and cand.get('ski') == aki:
            ski_matches.append(cand)
        else:
            dn_matches.append(cand)
    candidates = ski_matches if ski_matches else dn_matches
    if not candidates:
        return None

    def _sort_key(item):
        na = item.get('not_after')
        if na is None:
            return (0, 0.0, item['thumbprint'])
        try:
            return (1, na.timestamp(), item['thumbprint'])
        except Exception:
            return (0, 0.0, item['thumbprint'])

    candidates.sort(key=_sort_key, reverse=True)
    return candidates[0]


def _build_cert_chain(first_der, all_ders, cert_pool):
    """
    Build the ordered BloodHound CE certchain [leaf, intermediate..., root]
    starting from first_der and resolving parent certificates from cert_pool.
    """
    local_pool = dict(cert_pool)
    for raw in all_ders:
        info = _cert_chain_info(raw)
        if info:
            local_pool.setdefault(info['thumbprint'], info)

    first_info = _cert_chain_info(first_der) if first_der else None
    if not first_info:
        chain = []
        for raw in all_ders:
            tp = _cert_thumbprint(raw)
            if tp and tp not in chain:
                chain.append(tp)
        return chain

    chain = [first_info['thumbprint']]
    seen = {first_info['thumbprint']}
    curr = first_info
    while curr and not curr.get('is_self_signed') and len(chain) < 10:
        parent = _find_parent_cert(curr, local_pool, seen)
        if not parent:
            break
        chain.append(parent['thumbprint'])
        seen.add(parent['thumbprint'])
        curr = parent
    return chain


def _cross_cert_thumbprints(raw_values):
    if raw_values is None:
        return [], False
    if not isinstance(raw_values, list):
        raw_values = [raw_values]
    present = False
    thumbprints = []
    for raw in raw_values:
        if _der_bytes(raw):
            present = True
        for cert_bytes in _certs_in_pair(raw):
            thumbprint = _cert_thumbprint(cert_bytes)
            if thumbprint and thumbprint not in thumbprints:
                thumbprints.append(thumbprint)
    return thumbprints, present


def _text(value):
    """A single LDAP string, or None when the attribute is empty."""
    if isinstance(value, (list, tuple)):
        for item in value:
            text = _text(item)
            if text:
                return text
        return None
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        value = bytes(value).decode('utf-8', 'replace')
    text = str(value).strip()
    return text or None


def _texts(value):
    """LDAP multi-value as a list of strings."""
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        value = [value]
    result = []
    for item in value:
        text = _text(item)
        if text:
            result.append(text)
    return result


def _effective_ekus(schema_version, ekus, application_policies):
    """
    EKUs that end up in an issued certificate.

    msPKI-Certificate-Application-Policy wins, except on a schema version 1
    template whose pKIExtendedKeyUsage is not empty.
    """
    if schema_version == 1 and ekus:
        return list(ekus)
    return list(application_policies)


def _authentication_enabled(effective_ekus):
    """An empty effective EKU list means any purpose, which can authenticate."""
    if not effective_ekus:
        return True
    return any(eku in AUTH_EKUS for eku in effective_ekus)


def _whencreated_to_epoch(value):
    """Convert a whencreated datetime to a UTC epoch int."""
    if isinstance(value, (list, tuple)):
        return _whencreated_to_epoch(value[0]) if value else 0
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    if value is None:
        return 0
    try:
        if getattr(value, 'tzinfo', None) is not None:
            return int(value.timestamp())
        return int(calendar.timegm(value.timetuple()))
    except Exception:
        return 0


def _dacl_protected(sd):
    """SE_DACL_PROTECTED (0x1000). Independent of the control word's high bit."""
    try:
        return bool(int(sd.control) & 0x1000)
    except (TypeError, ValueError):
        return False


def _parent_dn(dn):
    """DN of the parent, keeping escaped commas inside the first RDN."""
    if not dn:
        return ""
    escaped = False
    for index, char in enumerate(str(dn)):
        if escaped:
            escaped = False
            continue
        if char == '\\':
            escaped = True
            continue
        if char == ',':
            return str(dn)[index + 1:]
    return ""


def _host_key(hostname):
    text = _text(hostname) or ""
    return text.rstrip('.').lower()


def _bh_name(label, domain):
    return ("%s@%s" % (_text(label) or "", domain)).upper()


def _json_safe(value):
    """Make one LDAP value writable as JSON without changing real strings or ints."""
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            return None
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode('utf-8', 'replace')
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, datetime.datetime):
        return _whencreated_to_epoch(value)
    if isinstance(value, datetime.timedelta):
        return _filetime_to_span(value)
    return str(value)


# ===========================================================================
# ADCS ACL parsing
# ===========================================================================

def _object_ace_applies_to_class(ace_obj, objecttype_guid_map, entrytype):
    if not ace_obj.acedata.has_flag(ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT):
        return True
    if objecttype_guid_map and entrytype and entrytype in objecttype_guid_map:
        return ace_applies(ace_obj.acedata.get_object_type().lower(), entrytype, objecttype_guid_map)
    return False


def _inherited_ace_applies(ace_obj, objecttype_guid_map, entrytype):
    if not (
        ace_obj.has_flag(ACE.INHERITED_ACE)
        and ace_obj.acedata.has_flag(ACCESS_ALLOWED_OBJECT_ACE.ACE_INHERITED_OBJECT_TYPE_PRESENT)
    ):
        return True
    if objecttype_guid_map and entrytype and entrytype in objecttype_guid_map:
        return ace_applies(ace_obj.acedata.get_inherited_object_type().lower(), entrytype, objecttype_guid_map)
    return True


def parse_certtemplate_acl(entry, acl, objecttype_guid_map=None, entrytype='pki-certificate-template'):
    """
    Parse ACL for a certificate template object.
    Returns (entry_with_IsACLProtected, list_of_ace_relations).
    """
    if not acl:
        return entry, []

    sd = SecurityDescriptor(BytesIO(acl))
    entry['IsACLProtected'] = _dacl_protected(sd)
    relations = []

    ignoresids = ["S-1-3-0", "S-1-5-18", "S-1-5-10"]

    # Owner (only when Owner SID is present in the SD)
    if sd.owner_sid:
        osid = str(sd.owner_sid)
        if osid not in ignoresids:
            relations.append(build_relation(osid, 'Owns', inherited=False))

    for ace_obj in getattr(sd.dacl, "aces", None) or []:
        if ace_obj.ace.AceType not in (0x00, 0x05):
            continue
        if ace_obj.acedata is None:
            continue
        if ace_obj.has_flag(ACE.INHERIT_ONLY_ACE):
            continue

        sid = str(ace_obj.acedata.sid)
        if sid in ignoresids:
            continue

        is_inherited = ace_obj.has_flag(ACE.INHERITED_ACE)

        if ace_obj.ace.AceType == 0x05:
            # ACCESS_ALLOWED_OBJECT_ACE
            if not _inherited_ace_applies(ace_obj, objecttype_guid_map, entrytype):
                continue

            mask = ace_obj.acedata.mask
            has_obj_type = ace_obj.acedata.has_flag(ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT)
            emitted_generic_write = False

            # --- Generic access (only when unscoped or scoped to this object class) ---
            if _object_ace_applies_to_class(ace_obj, objecttype_guid_map, entrytype):
                if mask.has_priv(ACCESS_MASK.GENERIC_ALL):
                    relations.append(build_relation(sid, 'GenericAll', inherited=is_inherited))
                    continue

                if mask.has_priv(ACCESS_MASK.GENERIC_WRITE):
                    relations.append(build_relation(sid, 'GenericWrite', inherited=is_inherited))
                    emitted_generic_write = True

                if mask.has_priv(ACCESS_MASK.WRITE_DACL):
                    relations.append(build_relation(sid, 'WriteDacl', inherited=is_inherited))

                if mask.has_priv(ACCESS_MASK.WRITE_OWNER):
                    relations.append(build_relation(sid, 'WriteOwner', inherited=is_inherited))

            # --- Property writes ---
            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_WRITE_PROP):
                if not has_obj_type:
                    if not emitted_generic_write:
                        relations.append(build_relation(sid, 'GenericWrite', inherited=is_inherited))
                else:
                    obj_type = ace_obj.acedata.data.ObjectType
                    if _same_guid(obj_type, ADCS_PROPERTY_GUIDS["msPKI-Enrollment-Flag"]):
                        relations.append(build_relation(sid, 'WritePKIEnrollmentFlag', inherited=is_inherited))
                    if _same_guid(obj_type, ADCS_PROPERTY_GUIDS["msPKI-Certificate-Name-Flag"]):
                        relations.append(build_relation(sid, 'WritePKINameFlag', inherited=is_inherited))

            # --- Extended rights (Enroll / AutoEnroll / AllExtendedRights) ---
            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_CONTROL_ACCESS):
                if not has_obj_type:
                    relations.append(build_relation(sid, 'AllExtendedRights', inherited=is_inherited))
                else:
                    obj_type = ace_obj.acedata.data.ObjectType
                    if _same_guid(obj_type, ADCS_EXTRIGHTS["Enroll"]):
                        relations.append(build_relation(sid, 'Enroll', inherited=is_inherited))
                    if _same_guid(obj_type, ADCS_EXTRIGHTS["AutoEnroll"]):
                        relations.append(build_relation(sid, 'AutoEnroll', inherited=is_inherited))

        elif ace_obj.ace.AceType == 0x00:
            # ACCESS_ALLOWED_ACE (no object type)
            mask = ace_obj.acedata.mask

            if mask.has_priv(ACCESS_MASK.GENERIC_ALL):
                relations.append(build_relation(sid, 'GenericAll', inherited=is_inherited))
                continue

            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_WRITE_PROP):
                relations.append(build_relation(sid, 'GenericWrite', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.WRITE_OWNER):
                relations.append(build_relation(sid, 'WriteOwner', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.WRITE_DACL):
                relations.append(build_relation(sid, 'WriteDacl', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_CONTROL_ACCESS):
                relations.append(build_relation(sid, 'AllExtendedRights', inherited=is_inherited))

    return entry, relations


def parse_pki_object_acl(entry, acl, objecttype_guid_map=None, entrytype=None):
    """
    Parse ACL for PKI objects (Enterprise CAs, Root CAs, AIA CAs, NTAuth stores).
    Extracts Owns, GenericAll, GenericWrite, WriteDacl, WriteOwner,
    AllExtendedRights, Enroll, and AutoEnroll.

    ManageCA and ManageCertificates are CA-registry rights. They are not
    the Create Child / Delete Child bits on this object's Active Directory ACL.
    """
    if not acl:
        return entry, []

    sd = SecurityDescriptor(BytesIO(acl))
    entry['IsACLProtected'] = _dacl_protected(sd)
    relations = []

    ignoresids = ["S-1-3-0", "S-1-5-18", "S-1-5-10"]

    if sd.owner_sid:
        osid = str(sd.owner_sid)
        if osid not in ignoresids:
            relations.append(build_relation(osid, 'Owns', inherited=False))

    for ace_obj in getattr(sd.dacl, "aces", None) or []:
        if ace_obj.ace.AceType not in (0x00, 0x05):
            continue
        if ace_obj.acedata is None:
            continue
        if ace_obj.has_flag(ACE.INHERIT_ONLY_ACE):
            continue

        sid = str(ace_obj.acedata.sid)
        if sid in ignoresids:
            continue

        is_inherited = ace_obj.has_flag(ACE.INHERITED_ACE)

        if ace_obj.ace.AceType == 0x05:
            if not _inherited_ace_applies(ace_obj, objecttype_guid_map, entrytype):
                continue

            mask = ace_obj.acedata.mask
            has_obj_type = ace_obj.acedata.has_flag(ACCESS_ALLOWED_OBJECT_ACE.ACE_OBJECT_TYPE_PRESENT)
            emitted_generic_write = False

            if _object_ace_applies_to_class(ace_obj, objecttype_guid_map, entrytype):
                if mask.has_priv(ACCESS_MASK.GENERIC_ALL):
                    relations.append(build_relation(sid, 'GenericAll', inherited=is_inherited))
                    continue

                if mask.has_priv(ACCESS_MASK.GENERIC_WRITE):
                    relations.append(build_relation(sid, 'GenericWrite', inherited=is_inherited))
                    emitted_generic_write = True

                if mask.has_priv(ACCESS_MASK.WRITE_DACL):
                    relations.append(build_relation(sid, 'WriteDacl', inherited=is_inherited))

                if mask.has_priv(ACCESS_MASK.WRITE_OWNER):
                    relations.append(build_relation(sid, 'WriteOwner', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_WRITE_PROP):
                if not has_obj_type and not emitted_generic_write:
                    relations.append(build_relation(sid, 'GenericWrite', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_CONTROL_ACCESS):
                if not has_obj_type:
                    relations.append(build_relation(sid, 'AllExtendedRights', inherited=is_inherited))
                else:
                    obj_type = ace_obj.acedata.data.ObjectType
                    if _same_guid(obj_type, ADCS_EXTRIGHTS["Enroll"]):
                        relations.append(build_relation(sid, 'Enroll', inherited=is_inherited))
                    if _same_guid(obj_type, ADCS_EXTRIGHTS["AutoEnroll"]):
                        relations.append(build_relation(sid, 'AutoEnroll', inherited=is_inherited))

        elif ace_obj.ace.AceType == 0x00:
            mask = ace_obj.acedata.mask

            if mask.has_priv(ACCESS_MASK.GENERIC_ALL):
                relations.append(build_relation(sid, 'GenericAll', inherited=is_inherited))
                continue

            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_WRITE_PROP):
                relations.append(build_relation(sid, 'GenericWrite', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.WRITE_OWNER):
                relations.append(build_relation(sid, 'WriteOwner', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.WRITE_DACL):
                relations.append(build_relation(sid, 'WriteDacl', inherited=is_inherited))

            if mask.has_priv(ACCESS_MASK.ADS_RIGHT_DS_CONTROL_ACCESS):
                relations.append(build_relation(sid, 'AllExtendedRights', inherited=is_inherited))

    return entry, relations


# ===========================================================================
# Main enumerator class
# ===========================================================================

class ADCSEnumerator(object):
    """
    Enumerates AD Certificate Services objects via LDAP and writes
    BloodHound CE v6 compatible JSON output files.
    """

    def __init__(self, addomain, addc):
        self.addomain = addomain
        self.addc = addc
        self.resume = None
        self.timestamp = ""
        self.prefix = ""
        self.template_guids = {}
        self.template_guids_ready = False
        self._computer_sids_hydrated = False
        self._ca_cert_pool = {}
        self._root_certs_collected = False
        self._aia_certs_collected = False

    # -----------------------------------------------------------------------
    # Public entry point
    # -----------------------------------------------------------------------

    def enumerate_adcs(self, timestamp="", fileNamePrefix="", collect=None):
        """
        Enumerate ADCS objects and write one JSON file per phase.

        collect is unused. CertServices always writes all five files.
        """
        logging.info("Starting ADCS enumeration")
        self.timestamp = timestamp
        self.prefix = fileNamePrefix
        self._drop_legacy_adcs_phases()

        config_nc = self._get_config_nc()
        if not config_nc:
            logging.error("Could not determine configurationNamingContext. Aborting ADCS enumeration.")
            return

        pks_base = "CN=Public Key Services,CN=Services,%s" % config_nc
        resolver = AceResolver(self.addomain, self.addomain.objectresolver)
        container_guid_cache = {}

        self._run_phase(
            "certtemplates", "certtemplates.json", "certtemplates", "certificate templates",
            lambda: self._enumerate_certtemplates(pks_base, resolver, container_guid_cache))
        if not self.template_guids_ready:
            loaded = self._guids_from_output()
            if loaded is None:
                self.template_guids = self._get_certtemplate_guid_map(pks_base)
            else:
                self.template_guids = loaded
            self.template_guids_ready = True

        # Enumerate Root CAs and AIA CAs before Enterprise CAs so their
        # cACertificate values populate self._ca_cert_pool for certchain
        # construction without extra LDAP queries.
        self._run_phase(
            "rootcas", "rootcas.json", "rootcas", "Root CAs",
            lambda: self._enumerate_rootcas(pks_base, resolver, container_guid_cache))
        self._run_phase(
            "aiacas", "aiacas.json", "aiacas", "AIA CAs",
            lambda: self._enumerate_aiacas(pks_base, resolver, container_guid_cache))
        self._run_phase(
            "enterprisecas", "enterprisecas.json", "enterprisecas", "Enterprise CAs",
            lambda: self._enumerate_enterprisecas(pks_base, resolver, container_guid_cache))
        self._run_phase(
            "ntauthstores", "ntauthstores.json", "ntauthstores", "NTAuth stores",
            lambda: self._enumerate_ntauthstores(pks_base, resolver, container_guid_cache))

        logging.info("ADCS enumeration completed")

    def _run_phase(self, phase, basename, meta_type, label, collect):
        filename = output_filename(self.prefix, self.timestamp, basename)
        if not prepare_phase(self.resume, phase, filename, meta_type):
            return
        started = ldap_search_count()
        results = collect()
        written = self._write_json(filename, results, meta_type)
        logging.info("Found %u %s", written, label)
        finish_phase(self.resume, phase, [True])
        logging.info("%s: %d LDAP searches", phase, ldap_search_count() - started)

    # -----------------------------------------------------------------------
    # Config NC
    # -----------------------------------------------------------------------

    def _get_config_nc(self):
        try:
            return self.addc.ldap.server.info.other['configurationNamingContext'][0]
        except (KeyError, IndexError, TypeError, AttributeError):
            return None

    # -----------------------------------------------------------------------
    # Container GUID resolution
    # -----------------------------------------------------------------------

    def _get_container_guid(self, container_dn, cache):
        """Resolve the objectGUID for a container DN, with caching."""
        dn_upper = container_dn.upper()
        if dn_upper in cache:
            return cache[dn_upper]

        guid = ""
        entries = self.addc.search(
            "(objectClass=*)",
            ["objectGUID"],
            search_base=container_dn,
            search_scope=BASE,
            generator=True,
            progress_label="ADCS container",
        )
        for entry in entries:
            guid = _format_guid(ADUtils.get_entry_property(entry, "objectGUID", ""))
            break
        cache[dn_upper] = guid
        return guid

    def _build_contained_by(self, child_dn, cache):
        """Build the ContainedBy dict for an object given its DN."""
        parent_dn = _parent_dn(child_dn).lstrip(" ")
        if not parent_dn:
            return {"ObjectIdentifier": "", "ObjectType": "Container"}
        guid = self._get_container_guid(parent_dn, cache)
        return {"ObjectIdentifier": guid, "ObjectType": "Container"}

    def _drop_legacy_adcs_phases(self):
        """
        Recollect certificate services when a resumed file was written before
        the template, CA, and ACL properties this version emits.
        """
        if self.resume is None or not self._legacy_adcs_output():
            return
        kept = [phase for phase in self.resume.phases if phase not in (
            "certtemplates", "enterprisecas", "rootcas", "aiacas", "ntauthstores")]
        if len(kept) == len(self.resume.phases):
            return
        logging.warning(
            "Existing certificate services output is missing fields from this version. Those five phases will be collected again.")
        self.resume.phases = kept
        self.resume.save()

    def _legacy_adcs_output(self):
        checks = (
            ("certtemplates.json", "certtemplates", "certificatepolicy"),
            ("enterprisecas.json", "enterprisecas", "unresolvedpublishedtemplates"),
            ("rootcas.json", "rootcas", "isaclprotected"),
            ("aiacas.json", "aiacas", "isaclprotected"),
            ("ntauthstores.json", "ntauthstores", "isaclprotected"),
        )
        for basename, meta_type, prop in checks:
            props = self._first_properties(output_filename(self.prefix, self.timestamp, basename), meta_type)
            if props is not None and prop not in props:
                return True
        return False

    def _first_properties(self, filename, meta_type):
        if not valid_phase_count(filename, meta_type):
            return None
        for path in phase_part_paths(filename):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
            except (OSError, ValueError):
                return None
            for row in payload.get("data") or []:
                if isinstance(row, dict):
                    props = row.get("Properties")
                    return props if isinstance(props, dict) else {}
        return None

    # -----------------------------------------------------------------------
    # Shared helpers
    # -----------------------------------------------------------------------

    def _get_domain_name(self):
        return self.addomain.domain.upper()

    def _get_domain_sid(self):
        try:
            return self.addomain.domain_object.sid
        except AttributeError:
            return ""

    def _write_json(self, filename, data_list, meta_type):
        """
        Write a BloodHound CE v6 JSON file. The real name appears only after
        the footer has been flushed.
        """
        safe_rows = []
        for row in data_list:
            if not isinstance(row, dict) or not row.get("ObjectIdentifier"):
                logging.warning("Skipping a %s object with no objectGUID", meta_type)
                continue
            safe_rows.append(_json_safe(row))
        datastruct = {
            "data": safe_rows,
            "meta": {
                "methods": 0,
                "type": meta_type,
                "count": len(safe_rows),
                "version": 6
            }
        }
        indent = 1 if logging.getLogger().getEffectiveLevel() == logging.DEBUG else None
        partial = filename + ".partial"
        logging.debug("Opening file for writing: %s", filename)
        with open(partial, "w", encoding="utf-8") as handle:
            json.dump(datastruct, handle, indent=indent, default=str)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(partial, filename)
        return len(safe_rows)

    def _attach_aces(self, obj, entry, parser, resolver, label, entrytype=None):
        props = obj.setdefault("Properties", {})
        props["objectguid"] = obj.get("ObjectIdentifier") or ""
        props["isaclprotected"] = False
        props["doesanyacegrantownerrights"] = False
        props["doesanyinheritedacegrantownerrights"] = False
        sd_data = _sd_bytes(ADUtils.get_entry_property(entry, "nTSecurityDescriptor", default=None, raw=True))
        if not sd_data:
            return
        guid_map = getattr(self.addc, "objecttype_guid_map", None)
        try:
            _, aces = parser(obj, sd_data, guid_map, entrytype)
        except Exception:
            logging.warning("Could not parse the ACL on %s", label)
            return
        props["isaclprotected"] = bool(obj.get("IsACLProtected"))
        try:
            raw_sd = SecurityDescriptor(BytesIO(sd_data))
            does_any, does_inherited = check_owner_rights_aces(
                raw_sd, entrytype=entrytype, objecttype_guid_map=guid_map)
            props["doesanyacegrantownerrights"] = does_any
            props["doesanyinheritedacegrantownerrights"] = does_inherited
        except Exception:
            props["doesanyacegrantownerrights"] = any(ace.get("sid") == "S-1-3-4" for ace in aces)
            props["doesanyinheritedacegrantownerrights"] = any(
                ace.get("sid") == "S-1-3-4" and ace.get("inherited") for ace in aces)
        try:
            obj["Aces"] = resolver.resolve_aces(aces)
        except Exception:
            logging.warning("Could not resolve ACEs on %s", label)
            obj["Aces"] = []

    def _record(self, results, obj, entry, parser, resolver, label, entrytype=None):
        self._attach_aces(obj, entry, parser, resolver, label, entrytype=entrytype)
        if not obj.get("ObjectIdentifier"):
            logging.warning("Skipping %s because it has no objectGUID", label)
            return
        results.append(obj)

    def _remember_template_guid(self, guid, names):
        if not guid:
            return
        for name in names:
            key = (_text(name) or "").lower()
            if key:
                self.template_guids[key] = guid

    def _guids_from_output(self):
        """
        CN to objectGUID from a finished certtemplates file, or None when
        that file is not a complete phase.
        """
        filename = output_filename(self.prefix, self.timestamp, "certtemplates.json")
        if valid_phase_count(filename, "certtemplates") is None:
            return None
        result = {}
        for path in phase_part_paths(filename):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
            except (OSError, ValueError):
                return None
            for row in payload.get("data") or []:
                if not isinstance(row, dict):
                    continue
                guid = row.get("ObjectIdentifier") or ""
                if not guid:
                    continue
                props = row.get("Properties") or {}
                names = [_cn_from_dn(props.get("distinguishedname") or "")]
                named = _text(props.get("name")) or ""
                if "@" in named:
                    names.append(named.rsplit("@", 1)[0])
                elif named:
                    names.append(named)
                for name in names:
                    key = (_text(name) or "").lower()
                    if key:
                        result[key] = guid
        return result

    def _cached_computer_sid(self, key):
        try:
            sid = self.addomain.computersidcache.get(key)
        except KeyError:
            return ""
        if isinstance(sid, (list, tuple)):
            sid = sid[0] if sid else ""
        text = _text(sid) or ""
        return text if text.upper().startswith("S-1-") else ""

    def _hydrate_computer_sids_from_output(self):
        """
        On resume the computer phase is not walked again, so the SID cache is
        empty. The computer JSON name is the DNS hostname.
        """
        if self._computer_sids_hydrated:
            return
        self._computer_sids_hydrated = True
        filename = output_filename(self.prefix, self.timestamp, "computers.json")
        if valid_phase_count(filename, "computers") is None:
            return
        loaded = 0
        for path in phase_part_paths(filename):
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
            except (OSError, ValueError):
                continue
            for row in payload.get("data") or []:
                if not isinstance(row, dict):
                    continue
                props = row.get("Properties") or {}
                key = _host_key(props.get("name"))
                sid = row.get("ObjectIdentifier") or ""
                if not key or not str(sid).upper().startswith("S-1-"):
                    continue
                if self._cached_computer_sid(key):
                    continue
                self.addomain.computersidcache.put(key, sid)
                loaded += 1
        if loaded:
            logging.debug("Loaded %d computer SIDs from %s", loaded, filename)

    def _hosting_computer_sid(self, dns_hostname):
        key = _host_key(dns_hostname)
        if not key:
            return ""
        sid = self._cached_computer_sid(key)
        if sid:
            return sid
        self._hydrate_computer_sids_from_output()
        sid = self._cached_computer_sid(key)
        if sid:
            return sid
        entries = self.addc.search(
            "(dNSHostName=%s)" % escape_filter_chars(key),
            ["objectSid", "dNSHostName"],
            generator=True,
            progress_label="Enterprise CA host",
        )
        for entry in entries:
            found = ADUtils.get_entry_property(entry, "objectSid", "")
            if found:
                self.addomain.computersidcache.put(key, found)
                return found
        if self.addc.gcldap is None and len(self.addomain.gcs()) > 0:
            self.addc.gc_connect()
        if self.addc.gcldap is not None:
            gc_entries = self.addc.search(
                "(dNSHostName=%s)" % escape_filter_chars(key),
                ["objectSid", "dNSHostName"],
                search_base="",
                use_gc=True,
                generator=True,
                progress_label="Enterprise CA host",
            )
            for entry in gc_entries:
                found = ADUtils.get_entry_property(entry, "objectSid", "")
                if found:
                    self.addomain.computersidcache.put(key, found)
                    return found
        logging.debug("Could not resolve hosting computer SID for %s", key)
        return ""

    def _get_all_raw_certs(self, entry):
        """Get list of all raw DER cACertificate values."""
        raw = ADUtils.get_entry_property(entry, 'cACertificate', default=[], raw=True)
        if not isinstance(raw, list):
            raw = [raw] if raw else []
        return raw

    def _register_ca_certs(self, raw_certs):
        for raw in raw_certs:
            info = _cert_chain_info(raw)
            if info:
                self._ca_cert_pool[info['thumbprint']] = info

    def _ensure_parent_ca_certs(self, pks_base, need_aia=True):
        """
        Seed self._ca_cert_pool from AD when Root CAs or AIA CAs were skipped
        on --resume so subordinate CA certchains still resolve completely.
        """
        if not self._root_certs_collected:
            entries = self.addc.search(
                "(objectClass=certificationAuthority)",
                ["cACertificate"],
                search_base="CN=Certification Authorities,%s" % pks_base,
                generator=True,
                progress_label="Root CA certs",
            )
            for entry in entries:
                self._register_ca_certs(self._get_all_raw_certs(entry))
            self._root_certs_collected = True
        if need_aia and not self._aia_certs_collected:
            entries = self.addc.search(
                "(objectClass=certificationAuthority)",
                ["cACertificate", "crossCertificatePair"],
                search_base="CN=AIA,%s" % pks_base,
                generator=True,
                progress_label="AIA CA certs",
            )
            for entry in entries:
                self._register_ca_certs(self._get_all_raw_certs(entry))
                raw_cross = ADUtils.get_entry_property(entry, "crossCertificatePair", default=[], raw=True)
                if not isinstance(raw_cross, list):
                    raw_cross = [raw_cross] if raw_cross else []
                for raw in raw_cross:
                    self._register_ca_certs(_certs_in_pair(raw))
            self._aia_certs_collected = True

    def _ca_cert_props(self, entry):
        """Thumbprint, name, full cert chain, CA basic constraints, and path length."""
        raws = self._get_all_raw_certs(entry)
        first = raws[0] if raws else None
        chain = _build_cert_chain(first, raws, self._ca_cert_pool)
        has_bc, path_len = _parse_basic_constraints(first) if first else (False, 0)
        thumb = chain[0] if chain else ""
        return thumb, thumb, chain, has_bc, path_len

    # -----------------------------------------------------------------------
    # Certificate Templates
    # -----------------------------------------------------------------------

    def _enumerate_certtemplates(self, pks_base, resolver, container_cache):
        search_base = "CN=Certificate Templates,%s" % pks_base
        ldap_filter = "(objectClass=pKICertificateTemplate)"
        attributes = [
            'cn', 'name', 'displayName', 'objectGUID', 'distinguishedName',
            'nTSecurityDescriptor', 'pKIExpirationPeriod', 'pKIOverlapPeriod',
            'msPKI-Enrollment-Flag', 'msPKI-Private-Key-Flag',
            'msPKI-Certificate-Name-Flag', 'msPKI-Certificate-Application-Policy',
            'msPKI-Certificate-Policy', 'msPKI-Minimal-Key-Size', 'msPKI-RA-Signature',
            'msPKI-Template-Schema-Version', 'msPKI-RA-Application-Policies',
            'msPKI-RA-Policies', 'pKIExtendedKeyUsage', 'whencreated', 'description',
            'msPKI-Cert-Template-OID',
        ]

        entries = self.addc.search(
            ldap_filter, attributes,
            search_base=search_base, generator=True, query_sd=True,
            progress_label="Certificate templates",
        )

        domain = self._get_domain_name()
        domain_sid = self._get_domain_sid()
        results = []

        for entry in entries:
            cn = ADUtils.get_entry_property(entry, 'cn', '')
            name = ADUtils.get_entry_property(entry, 'name', cn)
            dn = _text(ADUtils.get_entry_property(entry, 'distinguishedName', '')) or ""
            guid = _format_guid(ADUtils.get_entry_property(entry, 'objectGUID', ''))
            self._remember_template_guid(guid, (cn, name))
            display_name = _text(ADUtils.get_entry_property(entry, 'displayName', '')) or ""
            description = _text(ADUtils.get_entry_property(entry, 'description', None))
            whencreated = _whencreated_to_epoch(ADUtils.get_entry_property(entry, 'whencreated', 0))
            schema_version = _as_int(ADUtils.get_entry_property(entry, 'msPKI-Template-Schema-Version', 1), 1) or 1
            oid = _text(ADUtils.get_entry_property(entry, 'msPKI-Cert-Template-OID', '')) or ""

            enrollment_flag_int = _as_uint32(ADUtils.get_entry_property(entry, 'msPKI-Enrollment-Flag', 0))
            name_flag_int = _as_uint32(ADUtils.get_entry_property(entry, 'msPKI-Certificate-Name-Flag', 0))
            enrollment_flag_str = _flags_to_str(enrollment_flag_int, ENROLLMENT_FLAGS)
            name_flag_str = _flags_to_str(name_flag_int, CERT_NAME_FLAGS)

            requires_manager_approval = bool(enrollment_flag_int & CT_FLAG_PEND_ALL_REQUESTS)
            # 0x00080000 is the enrollment-flag bit. Some collectors also see it on the name flag.
            no_security_extension = bool(
                (enrollment_flag_int & CT_FLAG_NO_SECURITY_EXTENSION) or
                (name_flag_int & CT_FLAG_NO_SECURITY_EXTENSION))
            enrollee_supplies_subject = bool(name_flag_int & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
            subject_alt_require_upn = bool(name_flag_int & CT_FLAG_SUBJECT_ALT_REQUIRE_UPN)
            subject_alt_require_dns = bool(name_flag_int & CT_FLAG_SUBJECT_ALT_REQUIRE_DNS)
            subject_alt_require_domain_dns = bool(name_flag_int & CT_FLAG_SUBJECT_ALT_REQUIRE_DOMAIN_DNS)
            subject_alt_require_email = bool(name_flag_int & CT_FLAG_SUBJECT_ALT_REQUIRE_EMAIL)
            subject_alt_require_spn = bool(name_flag_int & CT_FLAG_SUBJECT_ALT_REQUIRE_SPN)
            subject_require_email = bool(name_flag_int & CT_FLAG_SUBJECT_REQUIRE_EMAIL)

            ra_signature = _as_int(ADUtils.get_entry_property(entry, 'msPKI-RA-Signature', 0), 0)
            ekus = _texts(ADUtils.get_entry_property(entry, 'pKIExtendedKeyUsage', default=[]))
            cert_app_policy = _texts(ADUtils.get_entry_property(entry, 'msPKI-Certificate-Application-Policy', default=[]))
            cert_policy = _texts(ADUtils.get_entry_property(entry, 'msPKI-Certificate-Policy', default=[]))
            ra_app_policies = _texts(ADUtils.get_entry_property(entry, 'msPKI-RA-Application-Policies', default=[]))
            issuance_policies = _texts(ADUtils.get_entry_property(entry, 'msPKI-RA-Policies', default=[]))
            effective_ekus = _effective_ekus(schema_version, ekus, cert_app_policy)
            auth_enabled = _authentication_enabled(effective_ekus)

            validity_period = _filetime_to_span(
                ADUtils.get_entry_property(entry, 'pKIExpirationPeriod', default=None, raw=True))
            renewal_period = _filetime_to_span(
                ADUtils.get_entry_property(entry, 'pKIOverlapPeriod', default=None, raw=True))

            tmpl = {
                "ObjectIdentifier": guid,
                "Properties": {
                    "domain": domain,
                    "name": _bh_name(name or cn, domain),
                    "distinguishedname": dn.upper(),
                    "domainsid": domain_sid,
                    "description": description,
                    "whencreated": whencreated,
                    "validityperiod": validity_period,
                    "renewalperiod": renewal_period,
                    "schemaversion": schema_version,
                    "displayname": display_name,
                    "oid": oid,
                    "enrollmentflag": enrollment_flag_str,
                    "requiresmanagerapproval": requires_manager_approval,
                    "nosecurityextension": no_security_extension,
                    "certificatenameflag": name_flag_str,
                    "enrolleesuppliessubject": enrollee_supplies_subject,
                    "subjectaltrequireupn": subject_alt_require_upn,
                    "subjectaltrequiredns": subject_alt_require_dns,
                    "subjectaltrequiredomaindns": subject_alt_require_domain_dns,
                    "subjectaltrequireemail": subject_alt_require_email,
                    "subjectaltrequirespn": subject_alt_require_spn,
                    "subjectrequireemail": subject_require_email,
                    "ekus": ekus,
                    "certificateapplicationpolicy": cert_app_policy,
                    "certificatepolicy": cert_policy,
                    "authorizedsignatures": ra_signature,
                    "applicationpolicies": ra_app_policies,
                    "issuancepolicies": issuance_policies,
                    "effectiveekus": effective_ekus,
                    "authenticationenabled": auth_enabled,
                },
                "Aces": [],
                "IsDeleted": False,
                "IsACLProtected": False,
                "ContainedBy": self._build_contained_by(dn, container_cache),
            }

            self._record(results, tmpl, entry, parse_certtemplate_acl, resolver, _text(name) or _text(cn) or dn, entrytype='pki-certificate-template')

        self.template_guids_ready = True
        return results

    # -----------------------------------------------------------------------
    # Enterprise CAs
    # -----------------------------------------------------------------------

    def _enumerate_enterprisecas(self, pks_base, resolver, container_cache):
        search_base = "CN=Enrollment Services,%s" % pks_base
        ldap_filter = "(objectClass=pKIEnrollmentService)"
        attributes = [
            'cn', 'name', 'objectGUID', 'distinguishedName',
            'nTSecurityDescriptor', 'dNSHostName', 'cACertificateDN',
            'cACertificate', 'certificateTemplates', 'whencreated',
            'description', 'flags',
        ]

        self._ensure_parent_ca_certs(pks_base, need_aia=True)

        entries = list(self.addc.search(
            ldap_filter, attributes,
            search_base=search_base, generator=True, query_sd=True,
            progress_label="Enterprise CAs",
        ))
        for entry in entries:
            self._register_ca_certs(self._get_all_raw_certs(entry))

        domain = self._get_domain_name()
        domain_sid = self._get_domain_sid()
        tmpl_guid_map = self.template_guids

        results = []

        for entry in entries:
            cn = ADUtils.get_entry_property(entry, 'cn', '')
            name = ADUtils.get_entry_property(entry, 'name', cn)
            dn = _text(ADUtils.get_entry_property(entry, 'distinguishedName', '')) or ""
            guid = _format_guid(ADUtils.get_entry_property(entry, 'objectGUID', ''))
            description = _text(ADUtils.get_entry_property(entry, 'description', None))
            whencreated = _whencreated_to_epoch(ADUtils.get_entry_property(entry, 'whencreated', 0))
            dns_hostname = _text(ADUtils.get_entry_property(entry, 'dNSHostName', '')) or ""
            ca_name = _text(ADUtils.get_entry_property(entry, 'name', cn)) or _text(cn) or ""
            flags_str = _flags_to_str(ADUtils.get_entry_property(entry, 'flags', 0), CA_FLAGS)

            thumbprint, certname, certchain, has_bc, bc_pl = self._ca_cert_props(entry)

            enabled_templates = []
            unresolved_templates = []
            for tmpl_cn in _texts(ADUtils.get_entry_property(entry, 'certificateTemplates', default=[])):
                tmpl_guid = tmpl_guid_map.get(tmpl_cn.lower(), "")
                if tmpl_guid:
                    enabled_templates.append({
                        "ObjectIdentifier": tmpl_guid,
                        "ObjectType": "CertTemplate",
                    })
                else:
                    unresolved_templates.append(tmpl_cn)

            hosting_computer_sid = self._hosting_computer_sid(dns_hostname)

            ca_obj = {
                "ObjectIdentifier": guid,
                "Properties": {
                    "domain": domain,
                    "name": _bh_name(name or cn, domain),
                    "distinguishedname": dn.upper(),
                    "domainsid": domain_sid,
                    "description": description,
                    "whencreated": whencreated,
                    "flags": flags_str,
                    "caname": ca_name,
                    "dnshostname": dns_hostname,
                    "certthumbprint": thumbprint,
                    "certname": certname,
                    "certchain": certchain,
                    "hasbasicconstraints": has_bc,
                    "basicconstraintpathlength": bc_pl,
                    "unresolvedpublishedtemplates": unresolved_templates,
                    "casecuritycollected": False,
                    "enrollmentagentrestrictionscollected": False,
                    "isuserspecifiessanenabledcollected": False,
                },
                "HostingComputer": hosting_computer_sid,
                "CARegistryData": {
                    "CASecurity": {
                        "Data": [],
                        "Collected": False,
                        "FailureReason": None,
                    },
                    "EnrollmentAgentRestrictions": {
                        "Restrictions": [],
                        "Collected": False,
                        "FailureReason": None,
                    },
                    "IsUserSpecifiesSanEnabled": {
                        "Value": False,
                        "Collected": False,
                        "FailureReason": None,
                    },
                },
                "EnabledCertTemplates": enabled_templates,
                "Aces": [],
                "IsDeleted": False,
                "IsACLProtected": False,
                "ContainedBy": self._build_contained_by(dn, container_cache),
            }

            self._record(results, ca_obj, entry, parse_pki_object_acl, resolver, _text(name) or _text(cn) or dn, entrytype='pki-enrollment-service')

        return results

    def _get_certtemplate_guid_map(self, pks_base):
        """Build a mapping of lowercase CN or name to objectGUID for all cert templates."""
        search_base = "CN=Certificate Templates,%s" % pks_base
        entries = self.addc.search(
            "(objectClass=pKICertificateTemplate)",
            ['cn', 'name', 'objectGUID'],
            search_base=search_base,
            generator=True,
            progress_label="Certificate templates",
        )
        result = {}
        for entry in entries:
            guid = _format_guid(ADUtils.get_entry_property(entry, 'objectGUID', ''))
            if not guid:
                continue
            for attr in ('cn', 'name'):
                key = (_text(ADUtils.get_entry_property(entry, attr, '')) or "").lower()
                if key:
                    result[key] = guid
        return result

    # -----------------------------------------------------------------------
    # Root CAs
    # -----------------------------------------------------------------------

    def _enumerate_rootcas(self, pks_base, resolver, container_cache):
        search_base = "CN=Certification Authorities,%s" % pks_base
        ldap_filter = "(objectClass=certificationAuthority)"
        attributes = [
            'cn', 'name', 'objectGUID', 'distinguishedName',
            'nTSecurityDescriptor', 'cACertificate', 'whencreated', 'description',
        ]

        entries = list(self.addc.search(
            ldap_filter, attributes,
            search_base=search_base, generator=True, query_sd=True,
            progress_label="Root CAs",
        ))
        for entry in entries:
            self._register_ca_certs(self._get_all_raw_certs(entry))
        self._root_certs_collected = True

        domain = self._get_domain_name()
        domain_sid = self._get_domain_sid()
        results = []

        for entry in entries:
            name = ADUtils.get_entry_property(entry, 'name', ADUtils.get_entry_property(entry, 'cn', ''))
            dn = _text(ADUtils.get_entry_property(entry, 'distinguishedName', '')) or ""
            guid = _format_guid(ADUtils.get_entry_property(entry, 'objectGUID', ''))
            description = _text(ADUtils.get_entry_property(entry, 'description', None))
            whencreated = _whencreated_to_epoch(ADUtils.get_entry_property(entry, 'whencreated', 0))
            thumbprint, certname, certchain, has_bc, bc_pl = self._ca_cert_props(entry)

            obj = {
                "ObjectIdentifier": guid,
                "DomainSID": domain_sid,
                "Properties": {
                    "domain": domain,
                    "name": _bh_name(name, domain),
                    "distinguishedname": dn.upper(),
                    "domainsid": domain_sid,
                    "description": description,
                    "whencreated": whencreated,
                    "certthumbprint": thumbprint,
                    "certname": certname,
                    "certchain": certchain,
                    "hasbasicconstraints": has_bc,
                    "basicconstraintpathlength": bc_pl,
                },
                "Aces": [],
                "IsDeleted": False,
                "IsACLProtected": False,
                "ContainedBy": self._build_contained_by(dn, container_cache),
            }

            self._record(results, obj, entry, parse_pki_object_acl, resolver, _text(name) or dn, entrytype='certification-authority')

        return results

    # -----------------------------------------------------------------------
    # AIA CAs
    # -----------------------------------------------------------------------

    def _enumerate_aiacas(self, pks_base, resolver, container_cache):
        search_base = "CN=AIA,%s" % pks_base
        ldap_filter = "(objectClass=certificationAuthority)"
        attributes = [
            'cn', 'name', 'objectGUID', 'distinguishedName',
            'nTSecurityDescriptor', 'cACertificate', 'crossCertificatePair',
            'whencreated', 'description',
        ]

        self._ensure_parent_ca_certs(pks_base, need_aia=False)

        entries = list(self.addc.search(
            ldap_filter, attributes,
            search_base=search_base, generator=True, query_sd=True,
            progress_label="AIA CAs",
        ))
        for entry in entries:
            self._register_ca_certs(self._get_all_raw_certs(entry))
            raw_cross = ADUtils.get_entry_property(entry, 'crossCertificatePair', default=[], raw=True)
            if not isinstance(raw_cross, list):
                raw_cross = [raw_cross] if raw_cross else []
            for raw in raw_cross:
                self._register_ca_certs(_certs_in_pair(raw))
        self._aia_certs_collected = True

        domain = self._get_domain_name()
        domain_sid = self._get_domain_sid()
        results = []

        for entry in entries:
            name = ADUtils.get_entry_property(entry, 'name', ADUtils.get_entry_property(entry, 'cn', ''))
            dn = _text(ADUtils.get_entry_property(entry, 'distinguishedName', '')) or ""
            guid = _format_guid(ADUtils.get_entry_property(entry, 'objectGUID', ''))
            description = _text(ADUtils.get_entry_property(entry, 'description', None))
            whencreated = _whencreated_to_epoch(ADUtils.get_entry_property(entry, 'whencreated', 0))
            thumbprint, certname, certchain, has_bc, bc_pl = self._ca_cert_props(entry)
            cross_cert_thumbprints, has_cross = _cross_cert_thumbprints(
                ADUtils.get_entry_property(entry, 'crossCertificatePair', default=[], raw=True))

            obj = {
                "ObjectIdentifier": guid,
                "Properties": {
                    "domain": domain,
                    "name": _bh_name(name, domain),
                    "distinguishedname": dn.upper(),
                    "domainsid": domain_sid,
                    "description": description,
                    "whencreated": whencreated,
                    "crosscertificatepair": cross_cert_thumbprints,
                    "hascrosscertificatepair": has_cross,
                    "certthumbprint": thumbprint,
                    "certname": certname,
                    "certchain": certchain,
                    "hasbasicconstraints": has_bc,
                    "basicconstraintpathlength": bc_pl,
                },
                "Aces": [],
                "IsDeleted": False,
                "IsACLProtected": False,
                "ContainedBy": self._build_contained_by(dn, container_cache),
            }

            self._record(results, obj, entry, parse_pki_object_acl, resolver, _text(name) or dn, entrytype='certification-authority')

        return results

    # -----------------------------------------------------------------------
    # NTAuth Store
    # -----------------------------------------------------------------------

    def _enumerate_ntauthstores(self, pks_base, resolver, container_cache):
        search_base = pks_base
        ldap_filter = "(cn=NTAuthCertificates)"
        attributes = [
            'cn', 'objectGUID', 'distinguishedName',
            'nTSecurityDescriptor', 'cACertificate', 'whencreated', 'description',
        ]

        entries = self.addc.search(
            ldap_filter, attributes,
            search_base=search_base, generator=True, query_sd=True,
            progress_label="NTAuth stores",
        )

        domain = self._get_domain_name()
        domain_sid = self._get_domain_sid()
        results = []

        for entry in entries:
            dn = _text(ADUtils.get_entry_property(entry, 'distinguishedName', '')) or ""
            guid = _format_guid(ADUtils.get_entry_property(entry, 'objectGUID', ''))
            description = _text(ADUtils.get_entry_property(entry, 'description', None))
            whencreated = _whencreated_to_epoch(ADUtils.get_entry_property(entry, 'whencreated', 0))
            cert_thumbprints = []
            for cert_der in self._get_all_raw_certs(entry):
                tp = _cert_thumbprint(cert_der)
                if tp and tp not in cert_thumbprints:
                    cert_thumbprints.append(tp)

            obj = {
                "ObjectIdentifier": guid,
                "DomainSID": domain_sid,
                "Properties": {
                    "domain": domain,
                    "name": ("NTAUTHCERTIFICATES@%s" % domain).upper(),
                    "distinguishedname": dn.upper(),
                    "domainsid": domain_sid,
                    "certthumbprints": cert_thumbprints,
                    "description": description,
                    "whencreated": whencreated,
                },
                "Aces": [],
                "IsDeleted": False,
                "IsACLProtected": False,
                "ContainedBy": self._build_contained_by(dn, container_cache),
            }

            self._record(results, obj, entry, parse_pki_object_acl, resolver, dn or "NTAuthCertificates", entrytype='certification-authority')

        return results

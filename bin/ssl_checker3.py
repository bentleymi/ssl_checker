#!/usr/bin/env python3
# Copyright 2016 Michael Camp Bentley aka JKat54
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
"""Index SSL certificate expiration dates for the certificate paths referenced
by Splunk's own configuration files, using Splunk's bundled openssl.

4.3.0 changes: removed the unused `six` import (ImportError on modern Splunk
pythons), SPLUNK_HOME-aware path discovery, per-certificate error isolation and
timeouts, closed config file handles. Event output format is UNCHANGED from
4.2.0 (cert="<path>" expires="<date>" lines on stdout).

4.3.4 changes: cert discovery is now extension-agnostic (Splunk does not care
about file extensions, so .crt/.cert/.cer are monitored too); adds the newer
TLS/SSL conf keys (server.conf [dataplaneSslConfig] serverCertDataplane, web.conf
caCertPath - previously listed but never matched, distsearch.conf [tokenExchKeys]
certDir+publicKey); directory-valued caPath/certDir entries are enumerated; and a
backstop sweep of $SPLUNK_HOME/etc/auth catches product-shipped and user-placed
certs no conf key references. Private-key-bearing keys (sslKeysfile, privKeyPath,
privateKey) are excluded: they carry no expiration."""
import os
import re
import subprocess
import sys

appBinDir = os.path.dirname(os.path.abspath(__file__))
splunkDir = os.environ.get('SPLUNK_HOME') or os.path.normpath(
    os.path.join(appBinDir, '..', '..', '..', '..'))
splunkBinPath = os.path.join(splunkDir, 'bin', 'splunk')

sslConfigFiles = ['deploymentclient.conf', 'distsearch.conf', 'inputs.conf',
                  'outputs.conf', 'server.conf', 'web.conf']
# Cert/CA-type conf keys: their values reference cert/CA material with ANY
# extension (Splunk does not care about extensions). Keys carrying private keys
# (sslKeysfile, privKeyPath, privateKey) are deliberately excluded.
CERT_KEYS = ['caCertFile', 'caPath', 'caCertPath', 'clientCert', 'rootCA',
             'serverCert', 'serverCertDataplane', 'sslCertPath', 'sslRootCAPath',
             'remote_queue.sqs_smartbus.large_message_store.sslRootCAPath',
             'remote.s3.sslRootCAPath']
CERT_FILE_EXTS = ('.pem', '.crt', '.cer')
SKIP_NAME_FRAGMENTS = ('privkey', 'private', '.key', '.orig', '.default',
                       'ca.srl', 'splunk.secret')


def find(name, path):
    for root, dirs, files in os.walk(path):
        if name in files:
            yield os.path.join(root, name)


def skip_name(name):
    low = name.lower()
    return any(frag in low for frag in SKIP_NAME_FRAGMENTS)


def cert_files_in(directory):
    out = []
    for root, dirs, files in os.walk(directory):
        for fn in files:
            if fn.lower().endswith(CERT_FILE_EXTS) and not skip_name(fn):
                out.append(os.path.join(root, fn))
    return out


def clean_value(raw):
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
        v = v[1:-1]
    return v.strip()


foundConfigFiles = set()
for configFile in sslConfigFiles:
    for foundConfigFile in find(configFile, splunkDir):
        foundConfigFiles.add(foundConfigFile)

certsToCheck = {}
for configFilePath in sorted(foundConfigFiles):
    try:
        with open(configFilePath, encoding='utf-8', errors='replace') as fh:
            lines = fh.readlines()
    except OSError:
        continue
    fileCerts = []
    tokenExch = {}
    for line in lines:
        m = re.match(r"^([a-zA-Z_][a-zA-Z_0-9.]*)\s*=\s*(.*)$", line)
        if not m:
            continue
        key = m.group(1)
        val = clean_value(m.group(2))
        if not val or val.startswith('#'):
            continue
        if key in CERT_KEYS:
            fileCerts.append((key, val))
        elif key == 'certDir':
            tokenExch['dir'] = val
        elif key == 'publicKey':
            tokenExch['pub'] = val
    fileCaPaths = [v.replace('$SPLUNK_HOME', splunkDir)
                   for k, v in fileCerts if k == 'caPath']
    for key, val in fileCerts:
        val = val.replace('$SPLUNK_HOME', splunkDir)
        if key == 'caPath':
            # a bare directory value is a cert store: enumerate it
            if os.path.isdir(val):
                for cf in cert_files_in(val):
                    certsToCheck[cf] = True
            elif os.path.isfile(val):
                certsToCheck[val] = True
            continue
        if os.path.isabs(val):
            certsToCheck[val] = True
        else:
            # relative: resolve against caPath (classic semantics) or the
            # conf's own directory (app-local confs)
            for caPath in fileCaPaths:
                certsToCheck[os.path.join(caPath, val)] = True
            if not fileCaPaths:
                certsToCheck[os.path.join(os.path.dirname(configFilePath), val)] = True
    if 'dir' in tokenExch:
        tokenDir = tokenExch['dir'].replace('$SPLUNK_HOME', splunkDir)
        if 'pub' in tokenExch:
            certsToCheck[os.path.join(tokenDir, tokenExch['pub'])] = True
        elif os.path.isdir(tokenDir):
            for cf in cert_files_in(tokenDir):
                certsToCheck[cf] = True

# Backstop sweep: product-shipped and user-placed certs under etc/auth that no
# conf key references (cloudCA.pem, ca.pem, custom .crt files, app stores...).
authDir = os.path.join(splunkDir, 'etc', 'auth')
if os.path.isdir(authDir):
    for cf in cert_files_in(authDir):
        certsToCheck[cf] = True

for sslPath in certsToCheck:
    if not sslPath:
        continue
    try:
        p1 = subprocess.run([splunkBinPath, "cmd", "openssl", "x509", "-enddate", "-noout",
                             "-in", sslPath],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
        dates = p1.stdout.decode('utf-8', 'replace')
        if p1.returncode != 0 or not dates.strip():
            continue
        message = 'cert="' + sslPath + '" ' + dates.replace('=', '="').replace('\n', '"|').replace('|', ' ')
        message = message.replace("notAfter", "expires")
        print(message)
    except Exception:
        # unreadable path / timeout: skip this cert, never abort the whole scan
        continue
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
4.2.0 (cert="<path>" expires="<date>" lines on stdout)."""
import os
import re
import subprocess
import sys

appBinDir = os.path.dirname(os.path.abspath(__file__))
splunkDir = os.environ.get('SPLUNK_HOME') or os.path.normpath(
    os.path.join(appBinDir, '..', '..', '..', '..'))
splunkBinPath = os.path.join(splunkDir, 'bin', 'splunk')

sslConfigFiles = {}
sslConfigFiles['deploymentclient.conf'] = ['caCertFile']
sslConfigFiles['inputs.conf'] = ['caCertFile','caPath','rootCA','serverCert','sslKeysfile','sslRootCAPath','remote_queue.sqs_smartbus.large_message_store.sslRootCAPath']
sslConfigFiles['outputs.conf'] = ['clientCert','sslCertPath','sslRootCAPath','remote_queue.sqs_smartbus.large_message_store.sslRootCAPath','remote.s3.sslRootCAPath']
sslConfigFiles['server.conf'] = ['caCertFile','caPath','rootCA','serverCert','sslKeysfile','sslRootCAPath','remote.s3.sslRootCAPath']
sslConfigFiles['web.conf'] = ['caCertPath','serverCert','sslRootCAPath']
uniqueSSLConfigKeys = ['caCertFile','caPath','clientCert','rootCA','serverCert','sslCertPath','sslKeysfile','sslRootCAPath','remote_queue.sqs_smartbus.large_message_store.sslRootCAPath','remote.s3.sslRootCAPath']

def find(name, path):
    for root, dirs, files in os.walk(path):
        if name in files:
            yield os.path.join(root, name)

foundConfigFiles = {}
for configFile in sslConfigFiles:
    for foundConfigFile in find(configFile, splunkDir):
        foundConfigFiles[foundConfigFile] = []

foundSSLPaths = {}
foundSSLPaths['sslPaths'] = {}
foundCAPaths = {}
foundCAPaths['caPaths'] = {}
caKeyPattern = re.compile(r"^caPath\s+?\=\s+?(.*)")
for configFilePath in foundConfigFiles:
    sslKeyMatches = 0
    caPathMatches = 0
    try:
        with open(configFilePath, encoding='utf-8', errors='replace') as fh:
            lines = fh.readlines()
    except OSError:
        continue
    for key in uniqueSSLConfigKeys:
        pattern = re.compile("^" + key + r"\s+?\=\s+?(.*\.[Pp][Ee][Mm])")
        for line in lines:
            for match in re.finditer(pattern, line):
                foundSSLPaths['sslPaths'][match.group(1)] = True
                sslKeyMatches = sslKeyMatches + 1
    for line in lines:
        for match in re.finditer(caKeyPattern, line):
            foundCAPaths['caPaths'][match.group(1)] = True
            caPathMatches = caPathMatches + 1
    if sslKeyMatches >= 1:
        foundConfigFiles[configFilePath].append(foundSSLPaths)
    if caPathMatches >= 1:
        foundConfigFiles[configFilePath].append(foundCAPaths)

certsToCheckTemp = {}
certsToCheck = {}
for configFile in foundConfigFiles:
    for item in foundConfigFiles[configFile]:
        if 'sslPaths' in item:
            for sslPath in item['sslPaths']:
                sslPath = sslPath.replace("$SPLUNK_HOME", splunkDir)
                match = re.match(r"^[\/|\\]", sslPath)
                if match:
                    certsToCheckTemp[sslPath] = True
                else:
                    sslPath = os.path.join("CA_PATH_HERE", sslPath)
                    certsToCheckTemp[sslPath] = True
        if 'caPaths' in item:
            for caPath in item['caPaths']:
                caPath = caPath.replace("$SPLUNK_HOME", splunkDir)
                for cert in certsToCheckTemp:
                    if re.match("CA_PATH_HERE", cert):
                        certsToCheck[cert.replace("CA_PATH_HERE", caPath)] = True
                    else:
                        certsToCheck[cert] = True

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
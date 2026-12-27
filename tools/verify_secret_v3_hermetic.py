#!/usr/bin/env python3
"""Pinned, non-mutating synthetic V3 review on a private tmpfs and isolated network.
Requires accessible Git objects from the exact reviewed stack, Blood 0.0.22,
the local native LLVM toolchain, system libsodium 1.0.18 and Python cryptography.
Writes only an aggregate JSON receipt to stdout; private synthetic roots vanish
with the mount namespace. No real credentials, provider or Kaspa connection.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile


V1 = 'eefb4d84dab8d7547663de519887cadc917b8cfa'
V2 = 'aa10288afe323b7976c13b4a12cc111e186a80e1'
V3 = 'a72c243219fbddede6821f17906a72f6a857fb2d'
SERVICE = 'd8aa7793e6875959e44d83db1589289360ef6219'
ENDPOINT_PUBLISHED = '56df5986eacda91430d1b2c8d1f7cfcf9e0aa3a1282af640fab54bde222b5279'
RELAY = '00adbfe80abd629d34adece8fccf986ef63606010495f6e05fed3c086b6d9fe7'
LEDGERS = {
    'DOT-SERVICE-PINS.json': '98bbb387722af53da0d1587b782c28640d4b3f08bec04bbb84aa86d60d7e89b0',
    'V3-NATIVE-SOURCE-SHA256SUMS': '4c4cd23f68e2216720fc01235942e34262ea49244016e8eee81b8c73f7cd7505',
    'V3-REVIEW-SHA256SUMS': '9aa96fa0ccaca0ad40df265ecace31fdb57a7f54d79cb0926425f0de6206f761',
}
HELPERS = {
    'prototype-v2/review/reference_kat.py': (
        'df9dafe8ca18a7cfca39fd42b2e7584f13a362fe',
        'eee90c923abe2eb65e6550fc10fb64176c180d6bd321efefde79f80909e67d8d'),
    'prototype-v2/review/wire_oracle.py': (
        'a6dd95546ab3b16764d2f89d0d0e2f53628997c7',
        '07a1c2409eaaea4d4b5240cdc87734794fc64b04c2b9c59495a8881831405515'),
}


def require(condition, label):
    # Never report source/private values in a failed synthetic review.
    if not condition:
        raise RuntimeError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(path):
    return sha(path.read_bytes())


def run(args, env, label, cwd=None, timeout=300):
    p = subprocess.run(
        [str(x) for x in args], cwd=cwd, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    require(p.returncode == 0, label + ' exited ' + str(p.returncode))
    return p.stdout


def checked_relative(p):
    q = PurePosixPath(p)
    require(not q.is_absolute() and '..' not in q.parts and q.parts, 'invalid path')
    return q


def export_blob(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    require(not path.exists(), 'duplicate export path')
    path.write_bytes(raw)


def namespaces():
    return {x: os.readlink('/proc/self/ns/' + x) for x in ('net', 'mnt', 'pid')}


def parse_args():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path,
                   help='Existing offline Git checkout or bare Git object store')
    p.add_argument('--blood', required=True, type=Path,
                   help='Absolute path to installed Blood 0.0.22')
    p.add_argument('--llvm-bin', required=True, type=Path, action='append')
    p.add_argument('--llvm-lib', type=Path, action='append', default=[])
    p.add_argument('--inner-namespaces', help=argparse.SUPPRESS)
    a = p.parse_args()
    a.repo = a.repo.resolve(strict=True)
    a.blood = a.blood.resolve(strict=True)
    a.llvm_bin = [x.resolve(strict=True) for x in a.llvm_bin]
    a.llvm_lib = [x.resolve(strict=True) for x in a.llvm_lib]
    a.service_ref = SERVICE
    return a


def minimal_environment(a, home):
    return {
        'PATH': ':'.join(str(x) for x in a.llvm_bin) + ':/usr/bin:/bin',
        'HOME': str(home), 'LANG': 'C', 'LC_ALL': 'C',
        'BLOOD_OFFLINE': '1', 'BLOOD_TOOLCHAIN_AUTO': '0',
        'BLOOD_NO_VERDICT_CACHE': '1',
        'LD_LIBRARY_PATH': ':'.join(str(x) for x in a.llvm_lib),
        'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
        'GIT_TERMINAL_PROMPT': '0',
    }


def stage_and_verify(a, root, env):
    def git(*args):
        return run(['git', '--no-replace-objects', '-C', a.repo, *args],
                   env, 'Git object access', cwd=root)

    require(git('rev-parse', V3 + '^').strip().decode() == V2, 'V3 parent changed')
    require(git('rev-parse', V2 + '^').strip().decode() == V1, 'V2 parent changed')
    require(git('rev-parse', a.service_ref + '^{commit}').strip().decode() == a.service_ref,
            'service commit unavailable')
    tree = {}
    for item in git('ls-tree', '-r', '-z', V3, '--', 'prototype-v3').split(b'\0'):
        if not item:
            continue
        meta, path = item.split(b'\t', 1)
        mode, typ, blob = meta.decode().split()
        name = path.decode('utf-8')
        checked_relative(name)
        require(mode in ('100644', '100755') and typ == 'blob', 'non-regular Git source')
        require(name.startswith('prototype-v3/'), 'unexpected export path')
        raw = git('cat-file', 'blob', blob)
        require(len(raw) <= 8*1024*1024, 'oversized source')
        export_blob(root / name, raw)
        tree[name] = blob
    require(len(tree) == 112, 'unexpected V3 source roster')
    v3 = root / 'prototype-v3'
    for name, expected in LEDGERS.items():
        require(digest(v3 / name) == expected, 'unrecognized dependency manifest')
    manifest_counts = {}
    reviewed = set()
    for name, expected_count in [
            ('V3-NATIVE-SOURCE-SHA256SUMS', 48),
            ('V3-REVIEW-SHA256SUMS', 111)]:
        files = set()
        for line in (v3 / name).read_text().splitlines():
            if not line.strip():
                continue
            expected, path = line.split(maxsplit=1)
            rel = 'prototype-v3/' + str(checked_relative(path.strip().lstrip('*')))
            require(rel in tree and rel not in files, 'unexpected ledger path')
            require(digest(root / rel) == expected, 'wrong pinned source hash')
            files.add(rel)
        require(len(files) == expected_count, 'wrong manifest count')
        manifest_counts[name] = len(files)
        if name == 'V3-REVIEW-SHA256SUMS':
            reviewed = files
    require(reviewed | {'prototype-v3/V3-REVIEW-SHA256SUMS'} == set(tree),
            'review ledger must cover exact V3 tree')
    for path, (blob, expected) in HELPERS.items():
        require(git('rev-parse', V2 + ':' + path).strip().decode() == blob,
                'V2 review helper changed')
        require(git('rev-parse', V3 + ':' + path).strip().decode() == blob,
                'stacked V2 review helper changed')
        raw = git('cat-file', 'blob', blob)
        require(sha(raw) == expected, 'V2 review helper hash changed')
        export_blob(root / path, raw)
    require(not (v3 / 'review').exists(), 'unexpected V3 review helper path')
    pins = json.loads((v3 / 'DOT-SERVICE-PINS.json').read_text())
    require(pins['nativeRelaySha256'] == RELAY, 'wrong relay build pin')
    paths = set()
    for e in pins['files']:
        path = str(checked_relative(e['path']))
        require(path.startswith(('service/relay/', 'service/receipts/')) and
                path not in paths, 'unexpected dependency')
        require(git('rev-parse', a.service_ref + ':' + path).strip().decode() ==
                e['gitBlob'], 'wrong public service blob')
        raw = git('cat-file', 'blob', e['gitBlob'])
        require(sha(raw) == e['sha256'], 'wrong public service SHA256')
        export_blob(root / path, raw)
        paths.add(path)
    require(len(paths) == 16, 'wrong public service dependency count')
    # Materialize the immutable service workspace as originally compiled,
    # including manifest-only members. Relay itself has no package dependencies.
    # Already reviewed files must match; all other files come from exact Git objects.
    for item in git('ls-tree', '-r', '-z', a.service_ref, '--', 'service').split(b'\0'):
        if not item:
            continue
        meta, path = item.split(b'\t', 1)
        mode, typ, blob = meta.decode().split()
        name = str(checked_relative(path.decode()))
        require(mode in ('100644', '100755') and typ == 'blob'
                and name.startswith('service/'), 'non-regular service source')
        if name in paths:
            continue
        raw = git('cat-file', 'blob', blob)
        require(len(raw) <= 8*1024*1024, 'oversized service source')
        export_blob(root / name, raw)
    return manifest_counts


def verify_inside(a):
    inner = namespaces()
    outer = json.loads(a.inner_namespaces)
    require(os.getpid() == 1 and os.getuid() == 0, 'inner worker must be namespace PID 1')
    uid_map = Path('/proc/self/uid_map').read_text().split()
    require(len(uid_map) == 3 and uid_map[0] == '0' and uid_map[2] == '1',
            'inner worker must have single mapped user')
    require(all(inner[k] != outer[k] for k in inner), 'requires fresh net/mount/PID namespaces')
    require([r.split(':', 1)[0].strip() for r in
             Path('/proc/net/dev').read_text().splitlines()[2:]] == ['lo'],
            'unexpected network interface')
    # Avoid leaving synthetic credentials in the caller's /tmp even on failure.
    run(['/usr/bin/mount', '--make-rprivate', '/'], {}, 'private mount propagation')
    run(['/usr/bin/mount', '-t', 'tmpfs', '-o', 'mode=1777,size=2G',
         'tmpfs', '/tmp'], {}, 'private test tmpfs')
    require(any(row.split()[4] == '/tmp' and ' - tmpfs ' in row
                for row in Path('/proc/self/mountinfo').read_text().splitlines()),
            'tmpfs did not mount')
    os.umask(0o077)
    require(sys.flags.isolated and sys.dont_write_bytecode, 'Python must be isolated')
    with tempfile.TemporaryDirectory(prefix='secret-v3-hermetic-', dir='/tmp') as work:
        root = Path(work)
        home = root / 'home'
        home.mkdir()
        env = minimal_environment(a, home)
        env['XDG_CACHE_HOME'] = str(home / 'cache')
        version = run([a.blood, '--version'], env, 'Blood version', cwd=root).decode().strip()
        require(version.startswith('blood 0.0.22 '), 'wrong Blood compiler')
        manifests = stage_and_verify(a, root, env)
        v3 = root / 'prototype-v3'
        relay = root / 'service'
        endpoint_bin = root / 'endpoint-native'
        relay_bin = root / 'secret-relay'

        def blood(pkg, db, label, *args):
            out = run([a.blood, '--db', root / db, *args], env, label,
                      cwd=pkg, timeout=900).decode(errors='strict')
            return out

        blood(v3, 'ep-db', 'V3 check', 'check', 'endpoint-v3')
        lint = blood(v3, 'ep-db', 'V3 lint', 'lint', 'endpoint-v3')
        require('0 lint finding' in lint, 'V3 lint must be clean')
        blood(v3, 'ep-db', 'V3 release build', 'build',
              'secret.endpoint_v3.main', '--release', '-o', endpoint_bin)
        endpoint_sha = digest(endpoint_bin)
        blood(relay, 'relay-db', 'relay check', 'check', 'relay')
        lint = blood(relay, 'relay-db', 'relay lint', 'lint', 'relay')
        require('0 lint finding' in lint, 'relay lint must be clean')
        blood(relay, 'relay-db', 'relay release build', 'build',
              'relay', '--release', '-o', relay_bin)
        require(digest(relay_bin) == RELAY, 'fresh relay differs from reviewed binary (public rebuilt SHA256 ' + digest(relay_bin) + ')')

        # Python -I ignores PYTHONPATH and the invoking cwd. Supply only two
        # provenance-checked lookup roots from the extracted reviewed objects.
        # Import helper modules explicitly and verify actual resolution.
        launch = '''
import importlib, pathlib, runpy, sys
qa, helpers, script, *args = sys.argv[1:]
sys.path[:0] = [qa, helpers]
for name in ("reference_kat", "wire_oracle"):
    m = importlib.import_module(name)
    assert pathlib.Path(m.__file__).resolve() == pathlib.Path(helpers, name + ".py").resolve()
sys.argv[:] = [str(pathlib.Path(qa, script)), *args]
runpy.run_path(sys.argv[0], run_name="__main__")
'''
        qa = v3 / 'review-v3'
        helpers = root / 'prototype-v2/review'
        receipts = {}
        expected = {'lab': (180,1376,21,27), 'runtime': (111,908,19,19)}

        def review(script, *args):
            out = run([sys.executable, '-I', '-B', '-c', launch, qa, helpers,
                       script, *args], env, script, cwd=root, timeout=600)
            return json.loads(out)

        for mode, want in expected.items():
            report = review('run_relay_v3.py', endpoint_bin, endpoint_sha, relay_bin,
                            outer['net'], '--mode', mode, '--retained-map', root / (mode+'.json'))
            # These are aggregate receipts, never expose the private role map.
            for key in ('externalNetwork','currentAnchorConfirmed','walletUsed',
                        'realProviders','productionAuthenticated'):
                require(report.get(key) is False, 'unexpected authority in review')
            require((report['actualCalls'],report['checks'],report['relayConnections'],
                     report['freshCertificatesVerified']) == want, 'V3 proof count changed')
            require(report['encryptedMessages'] == 8 and report['signedMockReceipts'] == 2
                    and report['nativeReceiptBatchVerified'] is True, 'V3 proof changed')
            allowed = ('actualCalls','checks','relayConnections','freshCertificatesVerified',
                       'encryptedMessages','signedMockReceipts','nativeReceiptBatchVerified')
            receipts[mode] = {k:report[k] for k in allowed}
        control = review('verify_mode_v3.py', endpoint_bin, endpoint_sha, outer['net'],
                         root / 'lab.json', root / 'runtime.json')
        require(control['count'] == 9 and
                all(k['exit'] == 2 and k['allEightPrivateRootsUnchanged'] is True
                    for k in control['cases']), 'mode substitution controls failed')
        return {
            'verified':True,'compiler':version,'v3':V3,'v2':V2,'v1':V1,
            'serviceRef':a.service_ref,'manifests':manifests,
            'helperBlobs':{p:b for p,(b,_) in HELPERS.items()},
            'serviceFilesVerified':16,'endpointBuildSha256':endpoint_sha,
            'endpointMatchesPublished':endpoint_sha==ENDPOINT_PUBLISHED,
            'relayBuildSha256':RELAY,'review':receipts,
            'unchangedModeRefusals':9,'noCallerPythonPath':True,
            'privateTmpfs':True,'isolatedNetwork':True,
            'externalNetwork':False,'realProviders':False,'walletUsed':False,
            'currentAnchorConfirmed':False,'productionAuthenticated':False,
        }


def main():
    require(sys.flags.isolated and sys.dont_write_bytecode, 'invoke Python with -I -B')
    a = parse_args()
    if a.inner_namespaces:
        print(json.dumps(verify_inside(a), sort_keys=True), flush=True)
        return
    # Pass only audited configuration into the inner worker. No user env,
    # PYTHONPATH, existing state or agent credentials. Fail closed if unshare,
    # private mount or native toolchain are unavailable.
    cmd = ['/usr/bin/unshare', '--user', '--map-root-user', '--mount',
           '--net', '--pid', '--fork', '--kill-child=KILL',
           sys.executable, '-I', '-B', str(Path(__file__).resolve()),
           '--repo', str(a.repo), '--blood', str(a.blood)]
    for path in a.llvm_bin:
        cmd.extend(['--llvm-bin', str(path)])
    for path in a.llvm_lib:
        cmd.extend(['--llvm-lib', str(path)])
    cmd.extend(['--inner-namespaces', json.dumps(namespaces())])
    result = subprocess.run(cmd, env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C',
                                    'HOME':'/nonexistent'}, check=False)
    raise SystemExit(result.returncode)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        # Timeout exceptions can contain detailed arguments. Never print args.
        print('Review failed: ' + ('timeout' if isinstance(e,subprocess.TimeoutExpired)
                                  else str(e)), file=sys.stderr)
        raise SystemExit(1)
    except Exception:
        # Do not print stack traces from the synthetic credential oracle.
        print('Review failed: invalid receipt or missing/corrupt dependency', file=sys.stderr)
        raise SystemExit(1)


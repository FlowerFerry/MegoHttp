"""Run the full config matrix, keeping one log per suite plus machine-readable results.

Lives in a file rather than an inline execute_code cell because the whole sweep
takes longer than one cell's timeout.

Evidence rules (so a reviewer can re-check every number):
  * every suite gets its own log under `_matrix_logs/<config>/`, including the
    exit code as the last line;
  * a suite with an unrecognised summary is an ERROR, not a pass;
  * a suite whose cases were all skipped is recorded as `all_skipped` so it is
    never counted as coverage;
  * `_matrix.json` carries both the per-config aggregate and every suite's
    rc/assertions/cases/skipped/summary/log path.
"""
import glob
import json
import os
import re
import subprocess

def kill_process_tree(pid):
    if os.name == 'nt':
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(pid)],
                       capture_output=True)

R = r'D:\_mego_openlib\MegoHttp'
# subdir is '' for Ninja (single-config) and 'Release' for the VS generator.
# Getting this wrong reports the PREVIOUS run's numbers, because the glob simply
# finds nothing and the suite count silently drops.
CONFIGS = [
    ('build_msvc', ''),
    ('build_msvc_std', ''),
    ('build_msvc_no_uvw', ''),
    ('build_msvc_no_uvw_std', ''),
    ('build_msvc_asio', ''),
    ('build_msvc_asio_std', ''),
    ('build_msvc_mbedtls', 'Release'),
    ('build_msvc_mbedtls_std', ''),
    ('build_tls_none', 'Release'),
    ('build_msvc_tls_none_memepp', ''),
    ('build_msvc_asio_mbedtls', ''),
    ('build_msvc_asio_mbedtls_std', ''),
    ('build_msvc_asio_tls_none', ''),
    ('build_msvc_asio_tls_none_std', ''),
]

SUMMARY = re.compile(r'\((\d+) assertions? in (\d+) test cases?\)')
SKIPPED = re.compile(r'test cases:\s+(\d+) \|\s+(\d+) passed \|\s+(\d+) skipped')


def run(name, subdir):
    exes = sorted(glob.glob(os.path.join(R, name, 'tests', subdir, 'test_*.exe')))
    logdir = os.path.join(R, '_matrix_logs', name)
    os.makedirs(logdir, exist_ok=True)
    suites = []
    for e in exes:
        base = os.path.basename(e)
        p = subprocess.Popen([e], cwd=os.path.dirname(e),
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            out_b, err_b = p.communicate(timeout=200)
            rc = p.returncode
            out = out_b.decode('utf-8', 'replace') + err_b.decode('utf-8', 'replace')
        except subprocess.TimeoutExpired:
            kill_process_tree(p.pid)
            try:
                out_b, err_b = p.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                out_b, err_b = p.communicate()
            rc, out = -1, out_b.decode('utf-8', 'replace') + err_b.decode('utf-8', 'replace')
        log_path = os.path.join(logdir, base + '.txt')
        with open(log_path, 'w', encoding='utf-8') as f:
            f.write(out)
            f.write('\n[exit=%d]\n' % rc)
        m = SUMMARY.search(out)
        sk = SKIPPED.search(out)
        multi = '[PASS] multi-TU link' in out
        if m:
            assertions, cases = int(m.group(1)), int(m.group(2))
            summary = m.group(0)
        elif sk:
            assertions, cases = 0, int(sk.group(1))
            summary = sk.group(0)
        else:
            assertions, cases = 0, 0
            summary = '[PASS] multi-TU link' if multi else ''
        skipped = int(sk.group(3)) if sk else 0
        suites.append({
            'suite': base,
            'rc': rc,
            'assertions': assertions,
            'cases': cases,
            'skipped': skipped,
            'all_skipped': bool(cases) and skipped >= cases,
            'summary': summary,
            'log': os.path.relpath(log_path, R).replace('\\', '/'),
            'known_summary': bool(m or sk or multi),
        })
    fails = [s['suite'] for s in suites
             if s['rc'] != 0 or not s['known_summary']]
    return {
        'name': name,
        'suites': len(suites),
        'assertions': sum(s['assertions'] for s in suites),
        'cases': sum(s['cases'] for s in suites),
        'skipped': sum(s['skipped'] for s in suites),
        'all_skipped': [s['suite'] for s in suites if s['all_skipped']],
        'fails': fails,
        'suite_details': suites,
    }


results = []
for name, sub in CONFIGS:
    if not os.path.isdir(os.path.join(R, name)):
        results.append({'name': name, 'missing': True})
        print(name, 'MISSING', flush=True)
        continue
    r = run(name, sub)
    results.append(r)
    print({k: r[k] for k in ('name', 'suites', 'assertions', 'cases', 'skipped', 'fails')}, flush=True)

with open(os.path.join(R, '_matrix.json'), 'w', encoding='utf-8') as f:
    json.dump(results, f, indent=1)
print('DONE', flush=True)

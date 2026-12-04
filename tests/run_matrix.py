"""Run the full config matrix, keeping one log per suite plus machine-readable results.

Lives in a file rather than an inline execute_code cell because the whole sweep
takes longer than one cell's timeout.

Evidence rules (so a reviewer can re-check every number):
  * every suite gets its own log under `_matrix_logs/<config>/`, including the
    exit code as the last line;
  * a suite with an unrecognised summary is an ERROR, not a pass;
  * a suite whose cases were all skipped is recorded as `all_skipped` so it is
    never counted as coverage;
  * ANY skip -- a Catch2 skipped case or a leftover `SKIP:` printf -- fails the
    suite and the sweep, and makes this script exit non-zero;
  * `_matrix.json` carries both the per-config aggregate and every suite's
    rc/assertions/cases/skipped/summary/log path.
"""
import glob
import json
import os
import re
import subprocess
import sys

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

# Optional filters, used when re-checking one configuration or when proving the
# failure path: MGHTTP_MATRIX_CONFIGS=build_msvc, MGHTTP_MATRIX_JSON=_matrix_x.json.
def selected_configs(configs):
    """Apply MGHTTP_MATRIX_CONFIGS; return None when nothing can be run."""
    only = os.environ.get('MGHTTP_MATRIX_CONFIGS', '').strip()
    if only:
        wanted = {x.strip() for x in only.split(',') if x.strip()}
        unknown = sorted(wanted - {c[0] for c in configs})
        if unknown:
            # A filter that matches nothing must not look like an empty green run.
            print('run_matrix: unknown configuration(s): ' + ', '.join(unknown),
                  file=sys.stderr)
            return None
        configs = [c for c in configs if c[0] in wanted]
    if not configs:
        print('run_matrix: no configuration selected', file=sys.stderr)
        return None
    return configs

SUMMARY = re.compile(r'\((\d+) assertions? in (\d+) test cases?\)')
SKIPPED = re.compile(r'test cases:\s+(\d+) \|\s+(\d+) passed \|\s+(\d+) skipped')


def list_registered_tests(name, subdir):
    """Ask CMake which tests this configuration builds.

    Globbing `test_*.exe` would also pick up a stale binary left behind by a
    test that a later CMake change removed from the build, and running it would
    report coverage the configuration no longer produces.
    """
    r = subprocess.run(
        ['ctest', '--test-dir', os.path.join(R, name),
         '-N', '--build-config', 'Release'],
        capture_output=True, text=True, encoding='utf-8', errors='replace')
    if r.returncode != 0:
        return None
    out = []
    for t in re.findall(r'Test\s+#\d+:\s+(\S+)', r.stdout):
        out.append((t, os.path.join(R, name, 'tests', subdir, t + '.exe')))
    return out


def run(name, subdir):
    listed = list_registered_tests(name, subdir)
    if listed is None:
        return {'name': name, 'suites': 0, 'assertions': 0, 'cases': 0,
                'skipped': 0, 'all_skipped': [], 'partial_skips': [],
                'fails': ['<ctest -N failed>'], 'suite_details': []}
    if not listed:
        # `Total Tests: 0` means this configuration verified nothing; an empty
        # run must never be reported as success.
        return {'name': name, 'suites': 0, 'assertions': 0, 'cases': 0,
                'skipped': 0, 'all_skipped': [], 'partial_skips': [],
                'fails': ['<no tests registered>'], 'suite_details': []}
    logdir = os.path.join(R, '_matrix_logs', name)
    os.makedirs(logdir, exist_ok=True)
    suites = []
    for tname, e in listed:
        base = tname + '.exe'
        if not os.path.isfile(e):
            # Registered but not built: the build tree is inconsistent with
            # the source; never silently drop the test.
            suites.append({
                'suite': base, 'rc': None, 'assertions': 0, 'cases': 0,
                'skipped': 0, 'all_skipped': False, 'summary': '',
                'log': '', 'known_summary': False, 'skip_markers': 0,
            })
            continue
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
            # A printf('SKIP: ...') return is not a Catch2 skip: it leaves the
            # suite green and hides an unrun case. Count it and fail the suite.
            'skip_markers': len(re.findall(r'(?m)^\s*SKIP:', out)),
        })
    fails = [s['suite'] for s in suites
             if s['rc'] != 0 or not s['known_summary']
             or s['skipped'] > 0 or s['skip_markers'] > 0]
    return {
        'name': name,
        'suites': len(suites),
        'assertions': sum(s['assertions'] for s in suites),
        'cases': sum(s['cases'] for s in suites),
        'skipped': sum(s['skipped'] for s in suites),
        'all_skipped': [s['suite'] for s in suites if s['all_skipped']],
        'partial_skips': [
            s['suite'] for s in suites
            if (s['skipped'] > 0 and s['skipped'] < max(s['cases'], 1))
            or s['skip_markers'] > 0
        ],
        'fails': fails,
        'suite_details': suites,
    }


def main():
    configs = selected_configs(CONFIGS)
    if configs is None:
        return 2
    out_json = (os.environ.get('MGHTTP_MATRIX_JSON') or
                os.path.join(R, '_matrix.json'))

    print('MGHTTP_TEST_PYTHON=' + (os.environ.get('MGHTTP_TEST_PYTHON') or '<unset>'),
          flush=True)
    results = []
    for name, sub in configs:
        if not os.path.isdir(os.path.join(R, name)):
            results.append({'name': name, 'missing': True})
            print(name, 'MISSING', flush=True)
            continue
        r = run(name, sub)
        results.append(r)
        print({k: r[k] for k in ('name', 'suites', 'assertions', 'cases',
                                 'skipped', 'fails')}, flush=True)

    if not results:
        # Never write an empty matrix and exit 0: that is indistinguishable
        # from "everything passed".
        print('MATRIX FAILED: no configuration ran', file=sys.stderr)
        return 1

    with open(out_json, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=1)

    # A configuration that registered zero suites verified nothing.
    failed = [r['name'] for r in results
              if r.get('missing') or r.get('fails') or r.get('suites', 0) == 0]
    if failed:
        print('MATRIX FAILED:', ', '.join(failed), flush=True)
        return 1
    print('DONE', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())

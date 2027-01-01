"""Check that each live site answers and runs the code on its main branch.

Exits 1 when something is newly wrong, so GitHub emails the repository owner.
A problem that was already reported is repeated once a day, not every hour.
Usage: deploys.py STATE_FILE
"""
import datetime as dt
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = os.environ.get('GITHUB_API_URL', 'https://api.github.com')
SITES = {
    'pq.akcin.net': ('mhmtkcn/pq', 'https://pq.akcin.net/api/version', 'commit'),
    'bgp.akcin.net': ('mhmtkcn/derbent', 'https://bgp.akcin.net/api/v1/version', 'revision'),
    'piri.akcin.net': ('mhmtkcn/piri', 'https://piri.akcin.net/build.json', 'commit'),
}
GRACE = dt.timedelta(hours=1)  # time for GitHub checks, the build and the deploy
RECHECK_SECONDS = int(os.environ.get('RECHECK_SECONDS', 600))
REPEAT_SECONDS = 23 * 3600


def get(url, tries=3):
    headers = {'User-Agent': 'deploy-check', 'Cache-Control': 'no-cache'}
    token = os.environ.get('GITHUB_TOKEN')
    if token and url.startswith(API + '/'):
        headers['Authorization'] = 'Bearer ' + token
    for left in reversed(range(tries)):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=20) as r:
                return json.loads(r.read(8 << 20))
        except (OSError, ValueError):
            if not left:
                raise
            time.sleep(5)


def problem(repo, url, field, now=None):
    """None if all is well, else (kind, explanation)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        live = str(get(url)[field])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 'down', f'does not answer ({exc})'
    until = urllib.parse.quote((now - GRACE).strftime('%Y-%m-%dT%H:%M:%SZ'))
    try:
        due = get(f'{API}/repos/{repo}/commits?sha=main&until={until}&per_page=1')[0]['sha']
        missing = get(f'{API}/repos/{repo}/compare/{live}...{due}')['ahead_by']
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 'unknown:' + live[:12], f'runs {live[:7]}, which is not on GitHub'
        print(f'::warning::cannot ask GitHub about {repo} ({exc})')
        return None
    except (OSError, ValueError, LookupError, TypeError) as exc:
        print(f'::warning::cannot ask GitHub about {repo} ({exc})')
        return None
    if missing:
        return 'behind:' + due[:12], f'still runs {live[:7]}; {due[:7]} on main was not deployed'
    return None


def main(state_file):
    path = pathlib.Path(state_file)
    try:
        before = json.loads(path.read_text())
    except (OSError, ValueError):
        before = {}
    found = {s: p for s, args in SITES.items() if (p := problem(*args))}
    if any(before.get(s, {}).get('kind') != p[0] for s, p in found.items()):
        time.sleep(RECHECK_SECONDS)  # a deploy or restart may be under way
        found = {s: p for s in found if (p := problem(*SITES[s]))}
    alert, after = False, {}
    for site in SITES:
        if site not in found:
            print(f'{site}: ok' + (' again' if site in before else ''))
            continue
        kind, text = found[site]
        old = before.get(site, {})
        new = old.get('kind') != kind or time.time() - old.get('told', 0) > REPEAT_SECONDS
        print(f'::{"error" if new else "warning"}::{site} {text}')
        alert |= new
        after[site] = {'kind': kind, 'told': time.time() if new else old['told']}
    path.write_text(json.dumps(after))
    if alert:
        print('On the server: sudo autodeploy status')
    return int(alert)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1]))

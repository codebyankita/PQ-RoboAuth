"""Write the per-case protocol test table (Appendix B) from results/attacks.json."""
import json, os
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
a = json.load(open(os.path.join(R, 'results', 'attacks.json')))
algs = list(a)
ids = [c['id'] for c in a[algs[0]]['cases']]
by = {alg: {c['id']: c for c in a[alg]['cases']} for alg in algs}
esc = lambda s: str(s).replace('_', r'\_').replace('%', r'\%').replace('&', r'\&')
rows = []
for i in ids:
    c = by[algs[0]][i]
    allpass = all(by[al][i]['pass'] for al in algs)
    got = {str(by[al][i]['got']) for al in algs}
    rows.append(f"{i} & {esc(c['case'])} & {esc(c['expected'])} & {esc('/'.join(sorted(got)))} & {'pass' if allpass else 'FAIL'}\\\\")
out = os.path.join(R, 'results', 'appendix_cases.tex')  # rows are pasted into Appendix B of main.tex
open(out, 'w').write('\n'.join(rows) + '\n')
print(len(rows), 'rows ->', out)

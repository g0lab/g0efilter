# Release notes from the commits since the previous release, as a JSON array of
# {sha, message, login} in the order GitHub's compare API lists them.

# Commits whose subject matches any of these are left out.
def excluded: [
  "(?i)^tests?:", "(?i)^ci:", "(?i)^dev:", "(?i)^style:", "(?i)^lint:",
  "(?i)merge conflict", "Merge pull request", "Merge branch"
];

# In this order each group takes the commits it matches from those still left; the
# last, with no pattern, takes the rest. Groups print in the same order.
def groups: [
  {title: "Added", pattern: "^\\s*feat(\\([^)]+\\))?!?:\\s+.+$"},
  {title: "Security", pattern: "^\\s*security(\\([^)]+\\))?!?:\\s+.+$"},
  {title: "Fixed", pattern: "^\\s*fix(\\([^)]+\\))?!?:\\s+.+$"},
  {title: "Changed", pattern: "^\\s*(refactor|perf|chore)(\\([^)]+\\))?!?:\\s+.+$"},
  {title: "Documentation", pattern: "^\\s*docs(\\([^)]+\\))?!?:\\s+.+$"},
  {title: "Other", pattern: null}
];

def line: "* \(.sha): \(.subject)" + (if .login then " (@\(.login))" else "" end);

[.[] | {sha, login, subject: (.message | split("\n")[0])}]
| map(select(.subject as $s | all(excluded[]; . as $re | $s | test($re) | not)))
| sort_by(.subject)
| reduce groups[] as $group ({left: ., out: []};
    (if $group.pattern then [.left[] | select(.subject | test($group.pattern))] else .left end) as $taken
    | .out += [{title: $group.title, commits: $taken}]
    | .left -= $taken)
| ["## Changelog"] + [.out[] | select(.commits != []) | "### \(.title)", (.commits[] | line)]
| join("\n") + "\n\n"
